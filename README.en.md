<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg" />
  <img alt="agy-unlock" src="assets/banner-dark.svg" width="100%" />
</picture>

<br /><br />

<p>
  <a href="https://github.com/whiteboxlab/agy-unlock/releases/latest">
    <img src="https://img.shields.io/github/v/release/whiteboxlab/agy-unlock?style=flat-square&color=10B981&label=release" alt="Latest Release" />
  </a>
  <a href="https://github.com/whiteboxlab/agy-unlock/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/whiteboxlab/agy-unlock/ci.yml?style=flat-square&label=CI" alt="CI" />
  </a>
  <img src="https://img.shields.io/badge/rust-2.31%20MB%20single%20binary-1E293B?style=flat-square&logo=rust&logoColor=white" alt="Rust Single Binary" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-334155?style=flat-square" alt="Platforms" />
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-0F766E?style=flat-square" alt="MIT License" />
  </a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#in-app-side-panel">In-App UI</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#presets--patch-sites">Presets &amp; Sites</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="README.md"><strong>中文文档</strong></a>
</p>

</div>

---

Stock **Antigravity Desktop** (`language_server`) and **`agy` CLI** enforce three hardcoded local ceilings: automatic context compaction at **256K tokens**, per-file rule truncation at **24 KB**, and an aggregate rules budget of **20K tokens**, along with remote experiment flags that override local fallbacks.

**agy-unlock** is a standalone Rust binary (**2.31 MB** on Windows x64, zero runtime dependencies) that resolves the Go symbol table and re-encodes those exact threshold instructions in place. The default `extended` preset touches **10 hunks / 34 bytes**, writes a **~3.7 KB** JSON undo journal for bit-exact SHA-256 signature restoration, hot-swaps running binaries cleanly without force-closing your IDE, and embeds all status checks, preset switching, and update prompts directly inside Antigravity.

<div align="center">
  <img src="assets/showcase-antigravity.png" alt="Antigravity Desktop with native monochrome agy-unlock auxiliary side panel, soft in-app toast, and borderless inline 734K active footer text" width="100%" />
  <p><sub>Antigravity Desktop running agy-unlock: native AUX_PANE side panel, borderless inline footer status, and auto-dismissing in-app toast</sub></p>
</div>

---

## Quick Start

### Option 1: Install Script (with SHA-256 verification)

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.ps1 | iex
```

**macOS / Linux**

```bash
curl -fsSL https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.sh | bash
```

### Option 2: Build from Source

```bash
git clone https://github.com/whiteboxlab/agy-unlock.git
cd agy-unlock
cargo build --release --locked
```

### Option 3: AI-Assisted Setup

Paste [docs/ai-install.md](docs/ai-install.md) into any terminal-enabled AI assistant (Claude Code, Codex, Antigravity) to download, verify SHA-256, run a dry-run diff, and apply cleanly.

### First Run

Run `agy-unlock` with no arguments for the interactive guided menu, or run:

```powershell
# 1. Apply the default `extended` preset (734K / 1 MiB / 128K) — hot-swaps even while running
agy-unlock apply

# 2. Install native side panel, auto hot-patch, and loopback CDP hints (skip if CLI-only)
agy-unlock plugin install

# 3. Install the <1ms `agy` CLI shell shim (takes effect in a new terminal)
agy-unlock shim install
```

> `agy-unlock` never force-closes your IDE: on Desktop, simply **restart Antigravity manually** when convenient (stale `.agy-old` files are auto-cleaned on next boot).

#### CLI-Only Users (without Antigravity Desktop)

```powershell
# 1. Hot-patch `agy` CLI directly (works even while other `agy` sessions run; new sessions use it immediately)
agy-unlock apply --only cli

# 2. Install the <1ms shell shim (reopen terminal; auto-heals future `agy` updates with a 1-line stderr notice)
agy-unlock shim install
```

---

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Desktop &amp; CLI Support</strong><br />
      Auto-discovers both Antigravity Desktop (<code>language_server</code>) and <code>agy</code> CLI across PE64, Mach-O Universal (per-slice), and ELF64 for x86-64 and ARM64.
    </td>
    <td width="50%" valign="top">
      <strong>Remote Override Handling</strong><br />
      Disables <code>applyFeatureProviderCheckpointOverrideConfig</code> and switches the <code>RulesBudget</code> / <code>CustomizationsBudget</code> conditional <code>jle</code> to <code>jmp</code>. Verified with 82.4 KB of rules loaded intact and sessions reaching 713.9K / 734.0K without early compaction.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>~3.7 KB Undo Journal &amp; Hot Switching</strong><br />
      Stores exact before/after hunk hex and SHA-256 digests instead of multi-hundred-MB <code>.bak</code> files. Switch presets directly from the reconstructed baseline, or run <code>agy-unlock restore</code> to recover the original signed binary bit-for-bit.
    </td>
    <td width="50%" valign="top">
      <strong>Strict All-or-Nothing Writes</strong><br />
      Validates immediate widths, offsets, and hunk overlap before atomically swapping the file. If any rule drifts on a new build, execution aborts with zero bytes changed (opt into partial patching with <code>--allow-partial</code>). Call-graph structural fallback handles method renames automatically.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Native In-App Panel</strong><br />
      Serves a lightweight local HTTP UI directly from Rust into Antigravity's <code>SIDECAR_UI_ENTRYPOINT_AUX_PANE</code>, adapts to dark and light themes via <code>theme-change</code> CSS variables, updates its tab title (<code>734K</code> / <code>Repatch</code>), and includes bilingual switching plus two-click restore confirmation.
    </td>
    <td width="50%" valign="top">
      <strong>Zero-Kill Hot-Swap &amp; CLI Shim</strong><br />
      Hot-patches running binaries cleanly on disk (Windows NTFS rename-aside to <code>.agy-old</code> with automatic next-boot cleanup; atomic POSIX <code>rename</code> on macOS/Linux) so your IDE is never force-closed. For CLI-only users, the shell shim checks <code>(size, mtime)</code> in under 1 ms before every <code>agy</code> run.
    </td>
  </tr>
</table>

---

## In-App Side Panel

Running `agy-unlock plugin install` writes the manifest and `logo.svg` into `~/.gemini/config/plugins/agy-unlock/` and merges `~/.gemini/config/config.json` without disturbing other plugins.

1. **Native Side Panel (works out of the box, no CDP required)**: Runs on `127.0.0.1:$ANTIGRAVITY_SIDECAR_WEB_PORT` with `X-Sidecar-Token` verification. Clean borderless monochrome layout adapting to dark and light themes: three active limits (`734K / 1 MiB / 128K`), preset picker with collapsible custom inputs, target status, switches, and two-step restore.
2. **In-App CDP Overlays (enabled automatically with `plugin install`)**: Configures strictly loopback `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` on shortcuts (skip with `--no-cdp`, revert anytime with `agy-unlock cdp disable`, or click **Enable in-app hints** inside the side panel). A pure-Rust WebSocket client injects Shadow-DOM-isolated elements:
   - **Auto-dismissing Toast**: Soft bottom-right notice confirming either `Patch ready (734K) — restart Antigravity to activate` after an automatic hot-patch, or `734K active` once active (`on-change` default, or `always` / `off`).
   - **Manual Update Bar**: When auto-repatch is turned off, shows a quiet bottom-right bar with a one-click **Patch now** button that hot-patches on disk without closing your window.
   - **Inline Footer Status**: Borderless muted toolbar text beside the model picker (`734K active` / `Restart to apply` / `Update · Patch` / `256K stock`) with a hover detail card containing a one-click **Hide** button (re-enable anytime from the side panel) and a `MutationObserver` to stay steady across React re-renders; coexists cleanly with `agy-capsule`.

<div align="center">
  <img src="assets/panel-modes.png" alt="Dark theme, light theme, update-ready state, and optional CDP in-app overlays" width="100%" />
  <p><sub>Top: native AUX_PANE panel (dark, light, hot-patched awaiting restart) — Bottom: optional loopback CDP overlay components</sub></p>
</div>

---

## Architecture

<div align="center">
  <img src="assets/architecture.svg" alt="agy-unlock architecture diagram" width="100%" />
</div>

1. **Container & Slice Parsing**: Parses PE64, Mach-O Universal Fat, and ELF64 sections and code-signature directories via `object`.
2. **Go Symbol Resolution**: Built-in Go 1.20+ `gopclntab` parser (`0xFFFFFFF1`), recovering `textStart` from `moduledata` / `.text` when zeroed (tested on `go1.28-20261102-RC01`).
3. **Instruction-Level Re-Encoding**:
   - **x86-64**: Uses `iced-x86` with `get_constant_offsets()` to patch exact `imm32` slots, rejecting narrow `imm8` operands and signed overflow; converts both short `jle` (`7E` → `EB`) and near `jle rel32` (`0F 8E` → `E9 + 90`) branches in place.
   - **ARM64**: Decodes `MOVZ` and `MOVZ+MOVK` pairs (enforcing exact 16-bit shift alignment for single `MOVZ` sites) plus `CBNZ` and `B.LE` branches.
4. **Atomic Swap & Rule Revisioning**: Writes and hashes in a staging file before replacing via `MoveFileExW` (Windows) or `rename` (Unix). Each journal records an independent `rules_rev` so CLI or UI releases never emit false rule-upgrade prompts.

> Built-in validation constrains all built-in rules and external `--rules <file.toml>` overrides strictly to the context and rule-truncation sites and numeric bounds listed below.

---

## Presets & Patch Sites

### Built-in Presets

| Preset | Context Compaction Ceiling | Per-File Rule Cap | Aggregate Rules Budget | ARM64 Single `MOVZ` |
| --- | ---: | ---: | ---: | :---: |
| Stock | `256,000` | `24,000 B` | `20,000` | — |
| `balanced` | `512,000` | `256 KiB` | `64K` (`65,536`) | Yes |
| **`extended` (default)** | **`734,000`** | **`1 MiB`** | **`128K` (`131,072`)** | **Yes** |
| `max` | `820,000` | `2 MiB` | `192K` (`196,608`) | Yes |

Custom values can be passed directly:

```powershell
agy-unlock apply --context-limit 768000 --rule-file-bytes 1048576 --rules-budget 131072
```

### Patch Sites (6 Core + 3 Opt-In)

| Rule ID | Go Symbol Suffix | Default / Instruction | Purpose | Scope |
| --- | --- | --- | --- | :---: |
| `checkpoint_clamp` | `utils.GetCheckpointConfig` | 3× `256,000` (`0x3E800`) | Raises auto-compaction ceiling (smaller 200K models remain bounded by their native window) | Core |
| `checkpoint_override_guard` | `config.applyCheckpointExperimentOverride` / `applyFeatureProviderCheckpointOverrideConfig` | `je → jmp` / `jne → nop; nop` | Bypasses remote checkpoint experiment override (dual-polarity + rename fallback) | Core |
| `rule_file_global` | `customizations.(*Manager).readGlobalRules` | `24,000` B | Raises global rule file truncation limit | Core |
| `rule_file_workspace` | `customizations.(*Manager).parseRuleFile` | `24,000` B | Raises workspace rule file truncation limit | Core |
| `rules_budget_enforce` | `customizations.(*Manager).computeTruncatedCustomizations` / `applyTruncation` | 2nd `20,000` + `jle → jmp` | Raises aggregate rules token budget & skips remote override (with call-graph fallback) | Core |
| `rules_budget_report` | `language_server.(*Server).GetTokenBase` | 2nd `20,000` + `jle → jmp` | Aligns reported rules token budget | Core |
| `workflow_file_limit` | `workflowSpecFromParsed` | `24,000` B | `--workflow-file-bytes` per-workflow markdown cap | Opt-in |
| `customizations_budget_enforce` | same as `rules_budget_enforce` | 1st `20,000` + `jle → jmp` | `--customizations-budget` skills/workflows/MCP budget | Opt-in |
| `customizations_budget_report` | `language_server.(*Server).GetTokenBase` | 1st `20,000` + `jle → jmp` | Aligns reported customizations budget | Opt-in |

> `agy` CLI `1.5.24+` also reads `AGY_CLI_AUTO_COMPACT_OVERRIDE` natively (e.g. `734000` or `75%`). `agy-unlock status -v` reports whether it is active.

---

## CLI Reference

Every subcommand accepts `--json`, `-v` / `--verbose` (paths, SHA-256 digests, and disassembly diffs), and `--lang zh|en`.

| Command | Description |
| --- | --- |
| `agy-unlock` | Launch the interactive guided menu |
| `agy-unlock status [-v] [--only ide\|cli]` | Show status of Desktop, CLI, sidecar plugin, CDP overlay, and shim (including restart-required state) |
| `agy-unlock apply [--preset <p>] [--dry-run] [--force]` | Apply or hot-switch preset cleanly even while running (`--dry-run` previews without writing) |
| `agy-unlock restore [--dry-run] [--use-full-backup]` | Restore exact original vendor-signed binary from undo journal (hot-swaps while running) |
| `agy-unlock plugin install [--prompt] [--toast on-change\|always\|off] [--no-badge]` | Install native side panel plugin (auto hot-patches on updates by default; pass `--prompt` for manual trigger) |
| `agy-unlock plugin status \| uninstall` | Inspect or remove the plugin and clean injected overlays |
| `agy-unlock cdp enable \| disable \| status` | Manage `--remote-debugging-port=0` on shortcuts (`127.0.0.1` only) |
| `agy-unlock shim install \| uninstall \| status` | Install or remove the `<1ms` `agy` CLI shell profile wrapper |
| `agy-unlock inspect [--disasm <pattern>]` | Deep read-only binary inspection and local constant probe |
| `agy-unlock watch [--once] [--interval 30]` | Watch for binary updates and re-apply when idle |
| `agy-unlock service install \| uninstall \| status` | Optional scheduled task (Task Scheduler / launchd / systemd) |
| `agy-unlock rules export-template \| validate <path>` | Export or validate an external TOML rule pack |
| `agy-unlock doctor` | Check discovered targets, process locks, codesign, and plugin health |

<details>
<summary><strong>Exit codes &amp; environment variables</strong></summary>

- `0`: Success
- `1`: Configuration, I/O, or general error
- `2`: Rule validation mismatch (zero bytes modified in strict mode)
- `3`: Target file exclusively locked or directory not writable
- `6`: Journal integrity check failed or file modified externally (zero bytes modified)
- `AGY_UNLOCK_HOME`: Override state directory (default `~/.agy-unlock`)
- `AGY_UNLOCK_GEMINI_CONFIG`: Override plugin config root (default `~/.gemini/config`)

</details>

---

## Platform Verification Matrix

| Target | Prebuilt Release | Verification |
| --- | :---: | --- |
| Windows `x86_64` | Yes (`+crt-static`) | **Live-verified** on Desktop `v44.9.1` (`223 MB`) & CLI `v1.5.30` (`300 MB`); 10 hunks / 34 B; live NTFS hot-swap + `restore` returns `Valid` Authenticode signature |
| Windows `aarch64` | Yes | Cross-compiled in GitHub Actions |
| macOS `aarch64` / `x86_64` | Yes | Built in GitHub Actions + covered by synthetic ARM64 / x86-64 tests (includes ad-hoc `codesign`) |
| Linux `x86_64` / `aarch64` | Yes | Built in GitHub Actions + 24 adversarial tests passing (incl. live hot-swap, dual-polarity & delayed-TCP tests) |

---

## FAQ

<details>
<summary><strong>Does raising the clamp break smaller 200K models?</strong></summary>

No. `utils.GetCheckpointConfig` controls the maximum auto-compaction clamp; each model still caps at its own native window size.

</details>

<details>
<summary><strong>What happens to the binary code signature?</strong></summary>

Modifying 34 bytes clears the PE Authenticode signature on Windows (on macOS, `agy-unlock` re-signs ad-hoc via `codesign` and preserves a full backup). Running `agy-unlock restore` (or clicking **Restore** twice in the side panel) reverts every hunk using the `~3.7 KB` undo journal, verifies the SHA-256 against the original digest, and restores the original `Google LLC` signature cleanly (restart Antigravity to activate if restored while running).

</details>

<details>
<summary><strong>What happens when Antigravity auto-updates?</strong></summary>

With `agy-unlock plugin install`, desktop auto-repatch is enabled by default: when an upstream update lands, it silently hot-patches the new binary on disk (~1s, never force-closing your app) and shows a soft reminder to restart Antigravity whenever convenient. Toggle it off in the side panel (or pass `--prompt`) to only show an in-app **Patch now** button. For CLI-only users, `agy-unlock shim install` checks in `<1ms` before every `agy` launch and prints a 1-line stderr notice whenever it auto-heals an updated `agy`. If upstream changes make any rule ambiguous, strict validation aborts with zero bytes changed.

</details>

<details>
<summary><strong>How do I uninstall completely?</strong></summary>

```powershell
agy-unlock plugin uninstall
agy-unlock shim uninstall
agy-unlock cdp disable      # only if you enabled CDP earlier
agy-unlock restore
```

Restart Antigravity manually, then delete `~/.local/bin/agy-unlock` (or `.exe`) and `~/.agy-unlock/`.

</details>

---

## License

Released under the [MIT License](LICENSE). `Antigravity` is a trademark of Google LLC. `agy-unlock` is an independent open-source project maintained by [WhiteBox](https://github.com/whiteboxlab).
