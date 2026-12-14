use crate::binary::{BinarySlice, CpuArch};
use crate::disasm_arm64::{self, Arm64BranchKind};
use crate::disasm_x86;
use crate::error::{Result, UnlockError};
use crate::gopclntab::{GoFunc, GoSymTable};
use iced_x86::Mnemonic;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Safe operating bounds preventing accidental bogus binary constants.
pub const MIN_CONTEXT_LIMIT: u64 = 64_000;
pub const MAX_CONTEXT_LIMIT: u64 = 1_000_000;
pub const MIN_RULE_FILE_BYTES: u64 = 24_000;
pub const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MIN_RULES_BUDGET: u64 = 20_000;
pub const MAX_RULES_BUDGET: u64 = 512_000;

/// Built-in preset names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Balanced,
    Extended,
    Max,
}

impl Preset {
    pub fn as_str(self) -> &'static str {
        match self {
            Preset::Balanced => "balanced",
            Preset::Extended => "extended",
            Preset::Max => "max",
        }
    }

    pub fn to_profile(self) -> PatchProfile {
        match self {
            Preset::Balanced => PatchProfile {
                preset_name: Some("balanced".into()),
                context_limit: Some(512_000),
                skip_remote_checkpoint_override: true,
                rule_file_bytes: Some(262_144),
                rules_budget: Some(65_536),
                skip_remote_budget_override: true,
                workflow_file_bytes: None,
                customizations_budget: None,
            },
            Preset::Extended => PatchProfile {
                preset_name: Some("extended".into()),
                context_limit: Some(734_000),
                skip_remote_checkpoint_override: true,
                rule_file_bytes: Some(1_048_576),
                rules_budget: Some(131_072),
                skip_remote_budget_override: true,
                workflow_file_bytes: None,
                customizations_budget: None,
            },
            Preset::Max => PatchProfile {
                preset_name: Some("max".into()),
                context_limit: Some(820_000),
                skip_remote_checkpoint_override: true,
                rule_file_bytes: Some(2_097_152),
                rules_budget: Some(196_608),
                skip_remote_budget_override: true,
                workflow_file_bytes: None,
                customizations_budget: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchProfile {
    pub preset_name: Option<String>,
    /// Context auto-compaction clamp ceiling (tokens). `None` leaves untouched.
    pub context_limit: Option<u64>,
    /// NOP the conditional jump applying remote checkpoint-variant overrides when `context_limit` is set.
    #[serde(default = "default_true")]
    pub skip_remote_checkpoint_override: bool,
    /// Single rule file truncation cap (bytes). `None` leaves untouched.
    pub rule_file_bytes: Option<u64>,
    /// Aggregate always-on + global rules budget (tokens). `None` leaves untouched.
    pub rules_budget: Option<u64>,
    /// Convert `jle <fallback>` (`b.le` on ARM64) into an unconditional jump so remote Mendel
    /// non-zero budget overrides cannot bypass the patched `rules_budget` / `customizations_budget`.
    #[serde(default = "default_true")]
    pub skip_remote_budget_override: bool,
    /// Optional workflow markdown truncation cap (bytes).
    #[serde(default)]
    pub workflow_file_bytes: Option<u64>,
    /// Optional skills/workflows/MCP customizations token budget (tokens).
    #[serde(default)]
    pub customizations_budget: Option<u64>,
}

fn default_true() -> bool {
    true
}

impl Default for PatchProfile {
    fn default() -> Self {
        Preset::Extended.to_profile()
    }
}

impl PatchProfile {
    pub fn validate(&self) -> Result<()> {
        if self.context_limit.is_none()
            && self.rule_file_bytes.is_none()
            && self.rules_budget.is_none()
            && self.workflow_file_bytes.is_none()
            && self.customizations_budget.is_none()
        {
            return Err(UnlockError::Config(
                "at least one patch setting must be enabled".into(),
            ));
        }
        if let Some(v) = self.context_limit {
            if !(MIN_CONTEXT_LIMIT..=MAX_CONTEXT_LIMIT).contains(&v) {
                return Err(UnlockError::Config(format!(
                    "context_limit must be in {MIN_CONTEXT_LIMIT}..={MAX_CONTEXT_LIMIT}, got {v}"
                )));
            }
        }
        if let Some(v) = self.rule_file_bytes {
            if !(MIN_RULE_FILE_BYTES..=MAX_RULE_FILE_BYTES).contains(&v) {
                return Err(UnlockError::Config(format!(
                    "rule_file_bytes must be in {MIN_RULE_FILE_BYTES}..={MAX_RULE_FILE_BYTES}, got {v}"
                )));
            }
        }
        if let Some(v) = self.rules_budget {
            if !(MIN_RULES_BUDGET..=MAX_RULES_BUDGET).contains(&v) {
                return Err(UnlockError::Config(format!(
                    "rules_budget must be in {MIN_RULES_BUDGET}..={MAX_RULES_BUDGET}, got {v}"
                )));
            }
        }
        if let Some(v) = self.workflow_file_bytes {
            if !(MIN_RULE_FILE_BYTES..=MAX_RULE_FILE_BYTES).contains(&v) {
                return Err(UnlockError::Config(format!(
                    "workflow_file_bytes must be in {MIN_RULE_FILE_BYTES}..={MAX_RULE_FILE_BYTES}, got {v}"
                )));
            }
        }
        if let Some(v) = self.customizations_budget {
            if !(MIN_RULES_BUDGET..=MAX_RULES_BUDGET).contains(&v) {
                return Err(UnlockError::Config(format!(
                    "customizations_budget must be in {MIN_RULES_BUDGET}..={MAX_RULES_BUDGET}, got {v}"
                )));
            }
        }
        Ok(())
    }

    pub fn value_for(&self, param: RuleParam) -> Option<u64> {
        match param {
            RuleParam::ContextLimit => self.context_limit,
            RuleParam::SkipRemoteCheckpointOverride => {
                if self.context_limit.is_some() && self.skip_remote_checkpoint_override {
                    Some(1)
                } else {
                    None
                }
            }
            RuleParam::RuleFileBytes => self.rule_file_bytes,
            RuleParam::RulesBudget => self.rules_budget,
            RuleParam::WorkflowFileBytes => self.workflow_file_bytes,
            RuleParam::CustomizationsBudget => self.customizations_budget,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleParam {
    ContextLimit,
    SkipRemoteCheckpointOverride,
    RuleFileBytes,
    RulesBudget,
    WorkflowFileBytes,
    CustomizationsBudget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MatchKind {
    /// Replace every decoded instruction immediate equal to `original` inside the matched function.
    /// Optionally requires a direct call whose symbol ends with one of `before_call_suffixes` within
    /// `call_window` instructions after the immediate, and/or restricts mnemonics.
    Immediate {
        original: u64,
        expected_count: usize,
        #[serde(default)]
        mnemonics: Vec<String>,
        #[serde(default)]
        before_call_suffixes: Vec<String>,
        #[serde(default = "default_call_window")]
        call_window: usize,
        /// Optional 0-based ordinal selector when a function legitimately contains `expected_total`
        /// matching immediates (e.g., `[0]` = customizations budget, `[1]` = rules budget).
        #[serde(default)]
        select_indices: Vec<usize>,
        /// When true (and remote budget overrides are skipped and `target_value != original`),
        /// also convert the unique preceding `jle <fallback>` (`b.le` on ARM64) into an
        /// unconditional `jmp` (`b`) targeting the same fallback block.
        #[serde(default)]
        force_fallback_branch: bool,
    },
    /// NOP the conditional branch immediately after:
    /// 1) a direct call matching `after_call_suffix`,
    /// 2) an indirect call (`featureProvider.IsEnabled`),
    /// 3) a boolean test (`test al, al` on x86-64; direct `cbnz`/`tbnz`/`b.ne` on ARM64),
    /// while skipping the block calling `guards_call_contains`.
    GuardedBoolBranchToNop {
        after_call_suffix: String,
        guards_call_contains: String,
        #[serde(default = "default_branch_window")]
        max_insns_after_key: usize,
    },
}

fn default_call_window() -> usize {
    24
}

fn default_branch_window() -> usize {
    40
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuralFallback {
    /// Substring required inside the Go symbol path (e.g. `customizations.(*Manager).`).
    pub symbol_contains: String,
    /// Substring required in at least one direct callee inside the function (case-insensitive).
    pub calls_contains_ci: String,
    /// Exact total number of matching `original` immediates inside the candidate function.
    pub exact_imm_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pub description: String,
    pub param: RuleParam,
    /// Ordered list of package-independent symbol suffixes (first matching suffix wins, must be unique).
    pub symbol_suffixes: Vec<String>,
    /// Optional suffix-independent structural fallback if upstream renames a method cleanly.
    #[serde(default)]
    pub fallback: Option<StructuralFallback>,
    pub matcher: MatchKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePack {
    pub schema_version: u32,
    #[serde(default)]
    pub replace_builtin: bool,
    pub rules: Vec<RuleSpec>,
}

/// Hard safety deny-list: external TOML rule packs may NEVER target auth, quota, billing,
/// safety filters, sandbox, or permission logic.
const FORBIDDEN_RULE_TOKENS: &[&str] = &[
    "auth",
    "oauth",
    "token_refresh",
    "credential",
    "quota",
    "billing",
    "subscription",
    "license",
    "entitlement",
    "payment",
    "safetyfilter",
    "disablesafety",
    "policyguardian",
    "proctorjudge",
    "permission",
    "sandbox",
    "killswitch",
];

pub fn validate_rule_spec(spec: &RuleSpec) -> Result<()> {
    if spec.id.trim().is_empty() {
        return Err(UnlockError::RuleSpec("rule id cannot be empty".into()));
    }
    if spec.symbol_suffixes.is_empty() {
        return Err(UnlockError::RuleSpec(format!(
            "rule `{}` must list at least one symbol_suffixes entry",
            spec.id
        )));
    }
    let check_text = |field: &str, text: &str| -> Result<()> {
        let lower = text.to_ascii_lowercase();
        for bad in FORBIDDEN_RULE_TOKENS {
            if lower.contains(bad) {
                return Err(UnlockError::RuleSpec(format!(
                    "rule `{}` {field} `{text}` rejected by safety policy (forbidden domain `{bad}`)",
                    spec.id
                )));
            }
        }
        Ok(())
    };
    for s in &spec.symbol_suffixes {
        check_text("symbol_suffix", s)?;
    }
    if let Some(fb) = &spec.fallback {
        check_text("fallback.symbol_contains", &fb.symbol_contains)?;
        check_text("fallback.calls_contains_ci", &fb.calls_contains_ci)?;
    }
    if let MatchKind::Immediate {
        expected_count,
        select_indices,
        ..
    } = &spec.matcher
    {
        if *expected_count == 0 {
            return Err(UnlockError::RuleSpec(format!(
                "rule `{}` expected_count must be >= 1",
                spec.id
            )));
        }
        for &idx in select_indices {
            if idx >= *expected_count {
                return Err(UnlockError::RuleSpec(format!(
                    "rule `{}` select_indices contains {idx} >= expected_count {expected_count}",
                    spec.id
                )));
            }
        }
    }
    Ok(())
}

/// Built-in clean-room rule definitions covering Antigravity Desktop and `agy` CLI.
pub fn builtin_rules() -> Vec<RuleSpec> {
    vec![
        RuleSpec {
            id: "checkpoint_clamp".into(),
            description: "Raise hardcoded 256,000-token auto-compaction clamp ceiling (smaller models remain safely bounded by their native window)".into(),
            param: RuleParam::ContextLimit,
            symbol_suffixes: vec!["utils.GetCheckpointConfig".into()],
            fallback: None,
            matcher: MatchKind::Immediate {
                original: 256_000,
                expected_count: 3,
                mnemonics: vec!["cmp".into(), "mov".into()],
                before_call_suffixes: vec![],
                call_window: 0,
                select_indices: vec![],
                force_fallback_branch: false,
            },
        },
        RuleSpec {
            id: "checkpoint_override_guard".into(),
            description: "Keep local CheckpointConfig ceiling instead of letting remote checkpoint-variant overrides shrink it".into(),
            param: RuleParam::SkipRemoteCheckpointOverride,
            symbol_suffixes: vec![
                "config.applyCheckpointExperimentOverride".into(),
                "config.applyFeatureProviderCheckpointOverrideConfig".into(),
            ],
            fallback: None,
            matcher: MatchKind::GuardedBoolBranchToNop {
                after_call_suffix: "selectCheckpointExperimentKey".into(),
                guards_call_contains: "getConfigFromFeatureProvider".into(),
                max_insns_after_key: 40,
            },
        },
        RuleSpec {
            id: "rule_file_global".into(),
            description: "Raise global rule file (GEMINI.md / AGENTS.md) truncation cap from 24,000 bytes".into(),
            param: RuleParam::RuleFileBytes,
            symbol_suffixes: vec!["customizations.(*Manager).readGlobalRules".into()],
            fallback: None,
            matcher: MatchKind::Immediate {
                original: 24_000,
                expected_count: 1,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![".Truncate".into()],
                call_window: 20,
                select_indices: vec![],
                force_fallback_branch: false,
            },
        },
        RuleSpec {
            id: "rule_file_workspace".into(),
            description: "Raise workspace/directory rule file truncation cap from 24,000 bytes".into(),
            param: RuleParam::RuleFileBytes,
            symbol_suffixes: vec!["customizations.(*Manager).parseRuleFile".into()],
            fallback: None,
            matcher: MatchKind::Immediate {
                original: 24_000,
                expected_count: 1,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![".Truncate".into()],
                call_window: 20,
                select_indices: vec![],
                force_fallback_branch: false,
            },
        },
        RuleSpec {
            id: "rules_budget_enforce".into(),
            description: "Raise default aggregate rules budget fallback from 20,000 tokens in customization truncator".into(),
            param: RuleParam::RulesBudget,
            symbol_suffixes: vec![
                "customizations.(*Manager).computeTruncatedCustomizations".into(),
                "customizations.(*Manager).applyTruncation".into(),
            ],
            fallback: Some(StructuralFallback {
                symbol_contains: "customizations.(*Manager).".into(),
                calls_contains_ci: "truncate".into(),
                exact_imm_count: 2,
            }),
            matcher: MatchKind::Immediate {
                original: 20_000,
                expected_count: 2,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![],
                call_window: 0,
                select_indices: vec![1],
                force_fallback_branch: true,
            },
        },
        RuleSpec {
            id: "rules_budget_report".into(),
            description: "Keep GetTokenBase reported RulesBudget aligned with the unlocked rules budget".into(),
            param: RuleParam::RulesBudget,
            symbol_suffixes: vec!["language_server.(*Server).GetTokenBase".into()],
            fallback: None,
            matcher: MatchKind::Immediate {
                original: 20_000,
                expected_count: 2,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![
                    ".TruncateFromBreakdown".into(),
                    ".truncateBreakdownWithExempt".into(),
                    ".truncateFromBreakdown".into(),
                ],
                call_window: 64,
                select_indices: vec![1],
                force_fallback_branch: true,
            },
        },
        RuleSpec {
            id: "workflow_file_limit".into(),
            description: "Raise workflow markdown truncation cap from 24,000 bytes (opt-in)".into(),
            param: RuleParam::WorkflowFileBytes,
            symbol_suffixes: vec!["customizations.workflowSpecFromParsed".into()],
            fallback: None,
            matcher: MatchKind::Immediate {
                original: 24_000,
                expected_count: 1,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![".Truncate".into()],
                call_window: 20,
                select_indices: vec![],
                force_fallback_branch: false,
            },
        },
        RuleSpec {
            id: "customizations_budget_enforce".into(),
            description: "Raise default skills/workflows/MCP customizations token budget from 20,000 tokens (opt-in)".into(),
            param: RuleParam::CustomizationsBudget,
            symbol_suffixes: vec![
                "customizations.(*Manager).computeTruncatedCustomizations".into(),
                "customizations.(*Manager).applyTruncation".into(),
            ],
            fallback: Some(StructuralFallback {
                symbol_contains: "customizations.(*Manager).".into(),
                calls_contains_ci: "truncate".into(),
                exact_imm_count: 2,
            }),
            matcher: MatchKind::Immediate {
                original: 20_000,
                expected_count: 2,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![],
                call_window: 0,
                select_indices: vec![0],
                force_fallback_branch: true,
            },
        },
        RuleSpec {
            id: "customizations_budget_report".into(),
            description: "Keep GetTokenBase reported customizations budget aligned (opt-in)".into(),
            param: RuleParam::CustomizationsBudget,
            symbol_suffixes: vec!["language_server.(*Server).GetTokenBase".into()],
            fallback: None,
            matcher: MatchKind::Immediate {
                original: 20_000,
                expected_count: 2,
                mnemonics: vec!["mov".into()],
                before_call_suffixes: vec![
                    ".TruncateFromBreakdown".into(),
                    ".truncateBreakdownWithExempt".into(),
                    ".truncateFromBreakdown".into(),
                ],
                call_window: 64,
                select_indices: vec![0],
                force_fallback_branch: true,
            },
        },
    ]
}

/// Load built-in rules optionally merged with (or replaced by) an external TOML rule pack.
pub fn load_rules(override_path: Option<&Path>) -> Result<Vec<RuleSpec>> {
    let mut rules = builtin_rules();
    let Some(path) = override_path else {
        return Ok(rules);
    };
    let text = std::fs::read_to_string(path).map_err(|e| {
        UnlockError::RuleSpec(format!("failed to read rule pack `{}`: {e}", path.display()))
    })?;
    let pack: RulePack = toml::from_str(&text).map_err(|e| {
        UnlockError::RuleSpec(format!("invalid TOML in `{}`: {e}", path.display()))
    })?;
    if pack.schema_version != 1 {
        return Err(UnlockError::RuleSpec(format!(
            "unsupported schema_version {} (expected 1)",
            pack.schema_version
        )));
    }
    for r in &pack.rules {
        validate_rule_spec(r)?;
    }
    if pack.replace_builtin {
        return Ok(pack.rules);
    }
    for incoming in pack.rules {
        if let Some(slot) = rules.iter_mut().find(|r| r.id == incoming.id) {
            *slot = incoming;
        } else {
            rules.push(incoming);
        }
    }
    Ok(rules)
}

pub fn export_rules_template() -> Result<String> {
    let pack = RulePack {
        schema_version: 1,
        replace_builtin: false,
        rules: builtin_rules(),
    };
    let body = toml::to_string_pretty(&pack)
        .map_err(|e| UnlockError::RuleSpec(format!("failed to serialize template: {e}")))?;
    Ok(format!(
        "# agy-unlock external rule override pack (schema_version = 1)\n\
         # Edit only the rule(s) you need to override and pass `--rules path/to/rules.toml`.\n\
         # Set `replace_builtin = true` to ignore built-in rules entirely.\n\n\
         {body}"
    ))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionMethod {
    ExactSuffix,
    AliasSuffix,
    StructuralFallback,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedHunk {
    pub rule_id: String,
    pub symbol: String,
    pub file_offset: u64,
    pub va: u64,
    pub orig_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
    pub orig_disasm: String,
    pub new_disasm: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleResolution {
    pub rule_id: String,
    pub description: String,
    pub param: RuleParam,
    pub enabled: bool,
    pub matched: bool,
    pub target_value: Option<u64>,
    pub resolved_symbol: Option<String>,
    pub resolved_via: Option<ResolutionMethod>,
    pub hunks: Vec<PlannedHunk>,
    pub diagnostic: Option<String>,
}

/// Resolve a single `RuleSpec` against one `BinarySlice` and `whole_file` bytes (clean baseline).
pub fn resolve_rule(
    spec: &RuleSpec,
    slice: &BinarySlice,
    whole_file: &[u8],
    syms: &GoSymTable,
    target_value: u64,
    force_branch_enabled: bool,
) -> RuleResolution {
    let base_err = |msg: String| RuleResolution {
        rule_id: spec.id.clone(),
        description: spec.description.clone(),
        param: spec.param,
        enabled: true,
        matched: false,
        target_value: Some(target_value),
        resolved_symbol: None,
        resolved_via: None,
        hunks: vec![],
        diagnostic: Some(msg),
    };

    // 1. Ordered suffix lookup
    let mut found: Option<(&GoFunc, ResolutionMethod)> = None;
    for (idx, suffix) in spec.symbol_suffixes.iter().enumerate() {
        let hits = syms.find_by_suffix(suffix);
        if hits.len() == 1 {
            let via = if idx == 0 {
                ResolutionMethod::ExactSuffix
            } else {
                ResolutionMethod::AliasSuffix
            };
            found = Some((hits[0], via));
            break;
        } else if hits.len() > 1 {
            return base_err(format!(
                "ambiguous symbol suffix `{suffix}` matched {} functions: {}",
                hits.len(),
                hits.iter()
                    .take(4)
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    // 2. Structural fallback if configured (for Immediate, or unique call-pair lookup for GuardedBoolBranchToNop)
    if found.is_none() {
        match (&spec.fallback, &spec.matcher) {
            (Some(fb), MatchKind::Immediate { original, mnemonics, .. }) => {
                match find_structural_fallback(slice, whole_file, syms, fb, *original, mnemonics) {
                    Ok(func) => found = Some((func, ResolutionMethod::StructuralFallback)),
                    Err(reason) => return base_err(reason),
                }
            }
            (
                _,
                MatchKind::GuardedBoolBranchToNop {
                    after_call_suffix,
                    guards_call_contains,
                    ..
                },
            ) => {
                if let Ok(func) = find_guarded_branch_fallback(
                    slice,
                    whole_file,
                    syms,
                    after_call_suffix,
                    guards_call_contains,
                ) {
                    found = Some((func, ResolutionMethod::StructuralFallback));
                }
            }
            _ => {}
        }
    }

    let Some((func, via)) = found else {
        return base_err(format!(
            "no symbol matched suffixes [{}]",
            spec.symbol_suffixes.join(", ")
        ));
    };

    let start = func.file_offset as usize;
    let end = start.saturating_add(func.size as usize);
    let Some(code) = whole_file.get(start..end) else {
        return base_err(format!(
            "function `{}` range {start:#x}..{end:#x} out of file bounds",
            func.name
        ));
    };

    let hunks_res = match slice.arch {
        CpuArch::X86_64 => match_x86(spec, func, code, syms, target_value, force_branch_enabled),
        CpuArch::Aarch64 => match_arm64(spec, func, code, syms, target_value, force_branch_enabled),
    };

    match hunks_res {
        Ok(hunks) => RuleResolution {
            rule_id: spec.id.clone(),
            description: spec.description.clone(),
            param: spec.param,
            enabled: true,
            matched: true,
            target_value: Some(target_value),
            resolved_symbol: Some(func.name.clone()),
            resolved_via: Some(via),
            hunks,
            diagnostic: None,
        },
        Err(msg) => RuleResolution {
            rule_id: spec.id.clone(),
            description: spec.description.clone(),
            param: spec.param,
            enabled: true,
            matched: false,
            target_value: Some(target_value),
            resolved_symbol: Some(func.name.clone()),
            resolved_via: Some(via),
            hunks: vec![],
            diagnostic: Some(msg),
        },
    }
}

fn find_structural_fallback<'a>(
    slice: &BinarySlice,
    whole_file: &[u8],
    syms: &'a GoSymTable,
    fb: &StructuralFallback,
    original: u64,
    mnemonics: &[String],
) -> std::result::Result<&'a GoFunc, String> {
    let needle_call = fb.calls_contains_ci.to_ascii_lowercase();
    let mut matches = Vec::new();
    for f in &syms.funcs {
        if !f.name.contains(&fb.symbol_contains) || f.size == 0 || f.size > 65_536 {
            continue;
        }
        let start = f.file_offset as usize;
        let end = start.saturating_add(f.size as usize);
        let Some(code) = whole_file.get(start..end) else {
            continue;
        };
        let ok = match slice.arch {
            CpuArch::X86_64 => {
                let dec = disasm_x86::analyze_function(code, f, syms);
                let has_call = dec.calls.iter().any(|c| {
                    c.target_name
                        .as_deref()
                        .map(|n| n.to_ascii_lowercase().contains(&needle_call))
                        .unwrap_or(false)
                });
                if !has_call {
                    false
                } else {
                    let cnt = dec
                        .immediates
                        .iter()
                        .filter(|h| h.value == original && h.imm_size >= 4 && x86_mnemonic_ok(h.mnemonic, mnemonics))
                        .count();
                    cnt == fb.exact_imm_count
                }
            }
            CpuArch::Aarch64 => {
                let dec = disasm_arm64::analyze_function(code, f, syms);
                let has_call = dec.calls.iter().any(|c| {
                    c.target_name
                        .as_deref()
                        .map(|n| n.to_ascii_lowercase().contains(&needle_call))
                        .unwrap_or(false)
                });
                has_call && dec.constants.iter().filter(|h| h.value == original).count() == fb.exact_imm_count
            }
        };
        if ok {
            matches.push(f);
        }
    }
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!(
            "suffix lookup missed and structural fallback (`{}` calling `*{}` with {}x imm={original}) matched 0 functions",
            fb.symbol_contains, fb.calls_contains_ci, fb.exact_imm_count
        )),
        n => Err(format!(
            "structural fallback ambiguous ({n} candidates: {})",
            matches
                .iter()
                .take(4)
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn find_guarded_branch_fallback<'a>(
    slice: &BinarySlice,
    whole_file: &[u8],
    syms: &'a GoSymTable,
    after_call_suffix: &str,
    guards_call_contains: &str,
) -> std::result::Result<&'a GoFunc, String> {
    let mut matches = Vec::new();
    for f in &syms.funcs {
        if f.size == 0 || f.size > 65_536 || !f.name.contains("config.") {
            continue;
        }
        let lower = f.name.to_ascii_lowercase();
        if FORBIDDEN_RULE_TOKENS.iter().any(|bad| lower.contains(bad)) {
            continue;
        }
        let start = f.file_offset as usize;
        let end = start.saturating_add(f.size as usize);
        let Some(code) = whole_file.get(start..end) else {
            continue;
        };
        let ok = match slice.arch {
            CpuArch::X86_64 => {
                let dec = disasm_x86::analyze_function(code, f, syms);
                let has_key = dec.calls.iter().any(|c| {
                    c.target_name
                        .as_deref()
                        .map_or(false, |n| n.ends_with(after_call_suffix))
                });
                let has_guard = dec.calls.iter().any(|c| {
                    c.target_name
                        .as_deref()
                        .map_or(false, |n| n.contains(guards_call_contains))
                });
                has_key && has_guard
            }
            CpuArch::Aarch64 => {
                let dec = disasm_arm64::analyze_function(code, f, syms);
                let has_key = dec.calls.iter().any(|c| {
                    c.target_name
                        .as_deref()
                        .map_or(false, |n| n.ends_with(after_call_suffix))
                });
                let has_guard = dec.calls.iter().any(|c| {
                    c.target_name
                        .as_deref()
                        .map_or(false, |n| n.contains(guards_call_contains))
                });
                has_key && has_guard
            }
        };
        if ok {
            matches.push(f);
        }
    }
    if matches.len() == 1 {
        Ok(matches[0])
    } else {
        Err(format!(
            "guarded-branch structural fallback matched {} candidates",
            matches.len()
        ))
    }
}

fn match_x86(
    spec: &RuleSpec,
    func: &GoFunc,
    code: &[u8],
    syms: &GoSymTable,
    target_value: u64,
    force_branch_enabled: bool,
) -> std::result::Result<Vec<PlannedHunk>, String> {
    let dec = disasm_x86::analyze_function(code, func, syms);
    match &spec.matcher {
        MatchKind::Immediate {
            original,
            expected_count,
            mnemonics,
            before_call_suffixes,
            call_window,
            select_indices,
            force_fallback_branch,
        } => {
            let candidates: Vec<_> = dec
                .immediates
                .iter()
                .filter(|h| {
                    if h.value != *original || h.imm_size < 4 {
                        return false;
                    }
                    if !x86_mnemonic_ok(h.mnemonic, mnemonics) {
                        return false;
                    }
                    if !before_call_suffixes.is_empty() {
                        let has_call = dec.calls.iter().any(|c| {
                            c.instr_index > h.instr_index
                                && c.instr_index - h.instr_index <= *call_window
                                && c.target_name.as_deref().map_or(false, |nm| {
                                    before_call_suffixes.iter().any(|suf| nm.ends_with(suf))
                                })
                        });
                        if !has_call {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            if candidates.len() != *expected_count {
                return Err(format!(
                    "expected {expected_count} instruction(s) with imm={original} in `{}`, found {}",
                    func.name,
                    candidates.len()
                ));
            }

            let chosen: Vec<_> = if select_indices.is_empty() {
                candidates
            } else {
                select_indices.iter().map(|&i| candidates[i]).collect()
            };

            let mut hunks = Vec::with_capacity(chosen.len() * 2);
            for hit in chosen {
                if *force_fallback_branch && force_branch_enabled && target_value != *original {
                    let guards: Vec<_> = dec
                        .branches
                        .iter()
                        .filter(|b| {
                            b.mnemonic == Mnemonic::Jle
                                && b.instr_index < hit.instr_index
                                && hit.instr_index - b.instr_index <= 36
                                && b.target_va <= hit.instr_va
                                && hit.instr_va - b.target_va <= 6
                        })
                        .collect();
                    if guards.len() != 1 {
                        return Err(format!(
                            "expected 1 preceding `jle` jumping to fallback imm={original} (@{:#x}) in `{}`, found {}",
                            hit.instr_va,
                            func.name,
                            guards.len()
                        ));
                    }
                    let br = guards[0];
                    let jmp_bytes =
                        disasm_x86::encode_cond_to_jmp(br).map_err(|e| e.to_string())?;
                    let new_disasm = disasm_x86::format_single_insn(&jmp_bytes, br.instr_va);
                    hunks.push(PlannedHunk {
                        rule_id: spec.id.clone(),
                        symbol: func.name.clone(),
                        file_offset: br.instr_file_offset,
                        va: br.instr_va,
                        orig_bytes: br.orig_instr_bytes.clone(),
                        new_bytes: jmp_bytes,
                        orig_disasm: br.text.clone(),
                        new_disasm,
                    });
                }
                let new_imm = disasm_x86::encode_patched_immediate(hit, target_value)
                    .map_err(|e| e.to_string())?;
                let local_off = (hit.imm_file_offset - hit.instr_file_offset) as usize;
                let orig_imm = hit.orig_instr_bytes[local_off..local_off + hit.imm_size].to_vec();
                let mut mutated_insn = hit.orig_instr_bytes.clone();
                mutated_insn[local_off..local_off + hit.imm_size].copy_from_slice(&new_imm);
                let new_disasm = disasm_x86::format_single_insn(&mutated_insn, hit.instr_va);
                hunks.push(PlannedHunk {
                    rule_id: spec.id.clone(),
                    symbol: func.name.clone(),
                    file_offset: hit.imm_file_offset,
                    va: hit.instr_va + local_off as u64,
                    orig_bytes: orig_imm,
                    new_bytes: new_imm,
                    orig_disasm: hit.text.clone(),
                    new_disasm,
                });
            }
            Ok(hunks)
        }
        MatchKind::GuardedBoolBranchToNop {
            after_call_suffix,
            guards_call_contains,
            max_insns_after_key,
        } => {
            let key_calls: Vec<_> = dec
                .calls
                .iter()
                .filter(|c| {
                    c.target_name
                        .as_deref()
                        .map_or(false, |n| n.ends_with(after_call_suffix))
                })
                .collect();
            if key_calls.len() != 1 {
                return Err(format!(
                    "expected 1 call to `*{after_call_suffix}` in `{}`, found {}",
                    func.name,
                    key_calls.len()
                ));
            }
            let key_idx = key_calls[0].instr_index;

            let guard_calls: Vec<_> = dec
                .calls
                .iter()
                .filter(|c| {
                    c.instr_index > key_idx
                        && c.target_name
                            .as_deref()
                            .map_or(false, |n| n.contains(guards_call_contains))
                })
                .collect();
            if guard_calls.len() != 1 {
                return Err(format!(
                    "expected 1 guarded call containing `{guards_call_contains}` after key in `{}`, found {}",
                    func.name,
                    guard_calls.len()
                ));
            }
            let guard_va = guard_calls[0].instr_va;
            let guard_idx = guard_calls[0].instr_index;

            let indirect_calls: Vec<_> = dec
                .calls
                .iter()
                .filter(|c| {
                    c.is_indirect
                        && c.instr_index > key_idx
                        && c.instr_index < guard_idx
                        && c.instr_index - key_idx <= *max_insns_after_key
                })
                .collect();
            if indirect_calls.len() != 1 {
                return Err(format!(
                    "expected 1 indirect IsEnabled call between key and override fetch in `{}`, found {}",
                    func.name,
                    indirect_calls.len()
                ));
            }
            let ind_idx = indirect_calls[0].instr_index;

            // Support both compiler branch polarities right after `test al, al`:
            // - Polarity A (`jne` jumping into override block: `instr_va < target_va < guard_va`): NOP the `jne`.
            // - Polarity B (`je` jumping past override block to early return: `guard_va < target_va < func_end`):
            //   convert `je` into unconditional `jmp` to the exact same skip target.
            let func_end_va = func.va.saturating_add(func.size);
            let matched_branches: Vec<(&disasm_x86::BranchHit, bool)> = dec
                .branches
                .iter()
                .filter_map(|b| {
                    if !(b.instr_index > ind_idx
                        && b.instr_index <= ind_idx + 4
                        && dec
                            .bool_tests
                            .iter()
                            .any(|&ti| ti > ind_idx && ti < b.instr_index))
                    {
                        return None;
                    }
                    if b.mnemonic == Mnemonic::Jne
                        && b.target_va > b.instr_va
                        && b.target_va < guard_va
                    {
                        Some((b, false))
                    } else if b.mnemonic == Mnemonic::Je
                        && b.target_va > guard_va
                        && b.target_va < func_end_va
                    {
                        Some((b, true))
                    } else {
                        None
                    }
                })
                .collect();

            if matched_branches.len() != 1 {
                return Err(format!(
                    "expected 1 guarded `jne`/`je` after `test al, al` in `{}`, found {}",
                    func.name,
                    matched_branches.len()
                ));
            }
            let (br, convert_to_jmp) = matched_branches[0];
            let patched = if convert_to_jmp {
                disasm_x86::encode_cond_to_jmp(br).map_err(|e| e.to_string())?
            } else {
                disasm_x86::encode_nop_branch(br).map_err(|e| e.to_string())?
            };
            let new_disasm = disasm_x86::format_single_insn(&patched, br.instr_va);
            Ok(vec![PlannedHunk {
                rule_id: spec.id.clone(),
                symbol: func.name.clone(),
                file_offset: br.instr_file_offset,
                va: br.instr_va,
                orig_bytes: br.orig_instr_bytes.clone(),
                new_bytes: patched,
                orig_disasm: br.text.clone(),
                new_disasm,
            }])
        }
    }
}

fn match_arm64(
    spec: &RuleSpec,
    func: &GoFunc,
    code: &[u8],
    syms: &GoSymTable,
    target_value: u64,
    force_branch_enabled: bool,
) -> std::result::Result<Vec<PlannedHunk>, String> {
    let dec = disasm_arm64::analyze_function(code, func, syms);
    match &spec.matcher {
        MatchKind::Immediate {
            original,
            expected_count,
            before_call_suffixes,
            call_window,
            select_indices,
            force_fallback_branch,
            ..
        } => {
            let candidates: Vec<_> = dec
                .constants
                .iter()
                .filter(|h| {
                    if h.value != *original {
                        return false;
                    }
                    if !before_call_suffixes.is_empty() {
                        let has_call = dec.calls.iter().any(|c| {
                            c.word_index > h.word_index
                                && c.word_index - h.word_index <= *call_window
                                && c.target_name.as_deref().map_or(false, |nm| {
                                    before_call_suffixes.iter().any(|suf| nm.ends_with(suf))
                                })
                        });
                        if !has_call {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            if candidates.len() != *expected_count {
                return Err(format!(
                    "expected {expected_count} ARM64 constant(s) == {original} in `{}`, found {}",
                    func.name,
                    candidates.len()
                ));
            }
            let chosen: Vec<_> = if select_indices.is_empty() {
                candidates
            } else {
                select_indices.iter().map(|&i| candidates[i]).collect()
            };
            let mut hunks = Vec::new();
            for hit in chosen {
                if *force_fallback_branch && force_branch_enabled && target_value != *original {
                    let guards: Vec<_> = dec
                        .branches
                        .iter()
                        .filter(|b| {
                            b.kind == Arm64BranchKind::Ble
                                && b.word_index < hit.word_index
                                && hit.word_index - b.word_index <= 36
                                && b.target_va <= hit.va
                                && hit.va - b.target_va <= 8
                        })
                        .collect();
                    if guards.len() != 1 {
                        return Err(format!(
                            "expected 1 preceding ARM64 `b.le` jumping to fallback imm={original} (@{:#x}) in `{}`, found {}",
                            hit.va,
                            func.name,
                            guards.len()
                        ));
                    }
                    let eh = disasm_arm64::encode_cond_to_b(guards[0]).map_err(|e| e.to_string())?;
                    hunks.push(PlannedHunk {
                        rule_id: spec.id.clone(),
                        symbol: func.name.clone(),
                        file_offset: eh.file_offset,
                        va: eh.va,
                        orig_bytes: eh.orig_bytes,
                        new_bytes: eh.new_bytes,
                        orig_disasm: guards[0].text.clone(),
                        new_disasm: eh.patched_text,
                    });
                }
                let encoded = disasm_arm64::encode_patched_constant(hit, target_value)
                    .map_err(|e| e.to_string())?;
                for eh in encoded {
                    hunks.push(PlannedHunk {
                        rule_id: spec.id.clone(),
                        symbol: func.name.clone(),
                        file_offset: eh.file_offset,
                        va: eh.va,
                        orig_bytes: eh.orig_bytes,
                        new_bytes: eh.new_bytes,
                        orig_disasm: hit.text.clone(),
                        new_disasm: eh.patched_text,
                    });
                }
            }
            Ok(hunks)
        }
        MatchKind::GuardedBoolBranchToNop {
            after_call_suffix,
            guards_call_contains,
            max_insns_after_key,
        } => {
            let key_calls: Vec<_> = dec
                .calls
                .iter()
                .filter(|c| {
                    c.target_name
                        .as_deref()
                        .map_or(false, |n| n.ends_with(after_call_suffix))
                })
                .collect();
            if key_calls.len() != 1 {
                return Err(format!(
                    "expected 1 BL to `*{after_call_suffix}` in `{}`, found {}",
                    func.name,
                    key_calls.len()
                ));
            }
            let key_idx = key_calls[0].word_index;
            let guard_calls: Vec<_> = dec
                .calls
                .iter()
                .filter(|c| {
                    c.word_index > key_idx
                        && c.target_name
                            .as_deref()
                            .map_or(false, |n| n.contains(guards_call_contains))
                })
                .collect();
            if guard_calls.len() != 1 {
                return Err(format!(
                    "expected 1 guarded BL containing `{guards_call_contains}` in `{}`, found {}",
                    func.name,
                    guard_calls.len()
                ));
            }
            let guard_va = guard_calls[0].va;
            let guard_idx = guard_calls[0].word_index;
            let indirect_calls: Vec<_> = dec
                .calls
                .iter()
                .filter(|c| {
                    c.is_indirect
                        && c.word_index > key_idx
                        && c.word_index < guard_idx
                        && c.word_index - key_idx <= *max_insns_after_key
                })
                .collect();
            if indirect_calls.len() != 1 {
                return Err(format!(
                    "expected 1 indirect BLR between key and override fetch in `{}`, found {}",
                    func.name,
                    indirect_calls.len()
                ));
            }
            let ind_idx = indirect_calls[0].word_index;
            let func_end_va = func.va.saturating_add(func.size);
            let matched: Vec<(&disasm_arm64::Arm64BranchHit, bool)> = dec
                .branches
                .iter()
                .filter_map(|b| {
                    if !(b.word_index > ind_idx && b.word_index <= ind_idx + 4) {
                        return None;
                    }
                    if matches!(
                        b.kind,
                        Arm64BranchKind::Cbnz | Arm64BranchKind::Tbnz | Arm64BranchKind::Bne
                    ) && b.target_va > b.va
                        && b.target_va < guard_va
                    {
                        Some((b, false))
                    } else if matches!(
                        b.kind,
                        Arm64BranchKind::Cbz | Arm64BranchKind::Tbz | Arm64BranchKind::Beq
                    ) && b.target_va > guard_va
                        && b.target_va < func_end_va
                    {
                        Some((b, true))
                    } else {
                        None
                    }
                })
                .collect();
            if matched.len() != 1 {
                return Err(format!(
                    "expected 1 ARM64 guarded branch in `{}`, found {}",
                    func.name,
                    matched.len()
                ));
            }
            let (br, convert_to_b) = matched[0];
            let eh = if convert_to_b {
                disasm_arm64::encode_cond_to_b(br).map_err(|e| e.to_string())?
            } else {
                disasm_arm64::encode_nop_branch(br)
            };
            Ok(vec![PlannedHunk {
                rule_id: spec.id.clone(),
                symbol: func.name.clone(),
                file_offset: eh.file_offset,
                va: eh.va,
                orig_bytes: eh.orig_bytes,
                new_bytes: eh.new_bytes,
                orig_disasm: br.text.clone(),
                new_disasm: eh.patched_text,
            }])
        }
    }
}

fn x86_mnemonic_ok(m: Mnemonic, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let name = match m {
        Mnemonic::Mov => "mov",
        Mnemonic::Cmp => "cmp",
        Mnemonic::Add => "add",
        Mnemonic::Sub => "sub",
        Mnemonic::Imul => "imul",
        _ => "",
    };
    allowed.iter().any(|a| a.eq_ignore_ascii_case(name))
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbedConstant {
    pub symbol: String,
    pub va: u64,
    pub file_offset: u64,
    pub value: u64,
    pub label: String,
    pub instruction: String,
}

const PROBE_VALUES: &[(u64, &str)] = &[
    (12_000, "12KB / legacy rule cap"),
    (16_384, "16K tokens (checkpoint output cap)"),
    (20_000, "20K tokens (rules/customizations budget)"),
    (24_000, "24KB (per-file rule/workflow cap)"),
    (32_768, "32K"),
    (40_000, "40K tokens (checkpoint reserve)"),
    (46_080, "45KiB (read_file / wakeup slice cap)"),
    (131_072, "128K"),
    (196_608, "192K"),
    (200_000, "200K"),
    (256_000, "256K (checkpoint clamp)"),
    (512_000, "512K"),
    (1_000_000, "1M tokens"),
    (1_048_576, "1MiB"),
    (4_194_304, "4MiB (default gRPC msg size)"),
];

/// Read-only probe discovering notable hardcoded local size/budget constants in safe app packages.
pub fn probe_local_constants(
    slice: &BinarySlice,
    whole_file: &[u8],
    syms: &GoSymTable,
    limit: usize,
) -> Vec<ProbedConstant> {
    let mut results = Vec::new();
    for f in &syms.funcs {
        if f.size == 0 || f.size > 32_768 {
            continue;
        }
        let is_scope = f.name.contains("cortex/customizations/customizations.")
            || f.name.contains("cortex/utils/utils.")
            || f.name.contains("cortex/config/config.")
            || f.name.contains("stepcompactor/stepcompactor.")
            || f.name.ends_with("language_server.(*Server).GetTokenBase");
        if !is_scope || f.name.contains("_go_proto") {
            continue;
        }
        let lower = f.name.to_ascii_lowercase();
        if FORBIDDEN_RULE_TOKENS.iter().any(|bad| lower.contains(bad)) {
            continue;
        }
        if !(lower.contains("rule")
            || lower.contains("trunc")
            || lower.contains("budget")
            || lower.contains("checkpoint")
            || lower.contains("compact")
            || lower.contains("tokenbase")
            || lower.contains("workflow")
            || lower.contains("wakeup")
            || lower.contains("perception")
            || lower.contains("size")
            || lower.contains("limit"))
        {
            continue;
        }
        let start = f.file_offset as usize;
        let end = start.saturating_add(f.size as usize);
        let Some(code) = whole_file.get(start..end) else {
            continue;
        };
        match slice.arch {
            CpuArch::X86_64 => {
                let dec = disasm_x86::analyze_function(code, f, syms);
                for hit in dec.immediates {
                    if hit.imm_size < 4 {
                        continue;
                    }
                    if let Some(&(_, label)) = PROBE_VALUES.iter().find(|&&(v, _)| v == hit.value) {
                        results.push(ProbedConstant {
                            symbol: f.name.clone(),
                            va: hit.instr_va,
                            file_offset: hit.imm_file_offset,
                            value: hit.value,
                            label: label.to_string(),
                            instruction: hit.text,
                        });
                        if results.len() >= limit {
                            return results;
                        }
                    }
                }
            }
            CpuArch::Aarch64 => {
                let dec = disasm_arm64::analyze_function(code, f, syms);
                for hit in dec.constants {
                    if let Some(&(_, label)) = PROBE_VALUES.iter().find(|&&(v, _)| v == hit.value) {
                        results.push(ProbedConstant {
                            symbol: f.name.clone(),
                            va: hit.va,
                            file_offset: hit.file_offset,
                            value: hit.value,
                            label: label.to_string(),
                            instruction: hit.text,
                        });
                        if results.len() >= limit {
                            return results;
                        }
                    }
                }
            }
        }
    }
    results
}

/// Detect whether the binary exposes the native `AGY_CLI_AUTO_COMPACT_OVERRIDE` CLI env helper.
pub fn has_cli_autocompact_env(syms: &GoSymTable) -> bool {
    !syms.find_by_suffix("store.AutoCompactOverrideSpec").is_empty()
}
