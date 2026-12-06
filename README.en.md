# agy-unlock

**Clean-room context auto-compaction & rules budget patcher for Antigravity Desktop (`language_server`) and `agy` CLI.**

Single static Rust binary with zero runtime dependencies (no Go, Python, or Node required). Parses Go `gopclntab` directly and decodes real instructions (`iced-x86` on x86-64, fixed-width ARM64 encoder/decoder on aarch64) instead of relying on brittle full package paths or fixed byte offsets. Backed by a KB-sized lossless Undo Journal for hot preset switching, bit-exact restoration of vendor signatures, and optional silent auto-heal after client updates.

[中文文档](README.md) · [AI-Assisted Setup](docs/ai-install.md)

> **Safety Boundary & Disclaimer**
>
> - Strictly adjusts **local** context auto-compaction clamp thresholds and rule/customization truncation caps. A hard deny-list (enforced on external TOML rule packs too) rejects any target related to authentication, billing, quota multipliers, permissions, sandboxing, or safety filters.
> - Patching invalidates the vendor's code signature (`agy-unlock restore` restores the original signed binary bit-for-bit via SHA-256 verification). On macOS, staged Mach-O binaries are automatically ad-hoc re-signed via `codesign --force --sign -` with an automatic full clean backup preserved for exact restoration.
> - Modifying proprietary client binaries may conflict with upstream Terms of Service. Use at your own discretion. This repository contains zero vendor binary slices or decompiled source code.

## Highlights

- **Desktop + CLI in one engine**: auto-discovers both Antigravity Desktop (`language_server`) and `agy` CLI, handling symbol divergence across releases (e.g. `computeTruncatedCustomizations` vs `applyTruncation`).
- **Real instruction decoding**: uses `iced-x86` `get_constant_offsets()` for exact immediate byte offsets and re-decodes every mutated instruction to verify round-trip integrity. Supports ordered alias suffixes, structural fallback matching, and external TOML rule packs (`--rules`).
- **Safe on smaller-context models**: patches the hardcoded `min(window - reserve, 256000)` clamp in `utils.GetCheckpointConfig`, so 200K-window models stay bounded by their real window instead of overflowing.
- **No 500 MB `.bak` piles**: stores exact `(offset, orig_bytes, new_bytes)` hunks plus full original/patched SHA-256 hashes in a ~2 KB JSON Undo Journal. Switch presets directly without restoring first. Pass `--full-backup` if you also want a complete copy.
- **Update survival without killing active work**: default on-demand CLI plus optional `watch` / `service install` (Windows hidden Task Scheduler XML, macOS `launchd` LaunchAgent, Linux `systemd --user` timer). Waits for updater writes to settle, patches atomically when idle, and records `pending` when locked — never force-kills live sessions.
- **Strict all-or-nothing atomicity**: any missing, drifted, or ambiguous rule aborts with zero bytes modified and prints a diagnostic (opt into partial patching explicitly via `--allow-partial`).

## Install

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.ps1 | iex
```

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.sh | bash
```

### Build from source (Rust 1.80+)

```bash
git clone https://github.com/whiteboxlab/agy-unlock.git
cd agy-unlock
cargo build --release --locked
```

## Usage

Default output is concise and guided (auto-detects Chinese/English; override with `--lang en|zh`). Pass `-v` / `--verbose` for raw disassembly diffs, offsets, and SHA-256 hashes, or `--json` for scripting.

```bash
# Simplest: launch the guided interactive menu
agy-unlock

# Close Antigravity, apply patch, and reopen automatically (~3s; preserves CDP port for agy-capsule)
agy-unlock relaunch

# Check patch, plugin, and CLI shim status
agy-unlock status

# Patch when Antigravity is already closed (or switch presets)
agy-unlock apply
agy-unlock apply --preset max
agy-unlock apply --dry-run -v

# Bit-exact restore of original vendor-signed binary
agy-unlock restore

# Native startup plugin — catches "Update & Restart" & shows silent desktop toast confirming active limits
agy-unlock plugin install                 # native Yes/No dialog on updated build + on-change toast (recommended)
agy-unlock plugin install --auto          # auto-relaunch once per new binary SHA-256
agy-unlock plugin install --notify always # toast policy: on-change (default) | always | off
agy-unlock plugin notify-test             # preview the silent OS toast
agy-unlock plugin uninstall

# Lightweight `agy` CLI shell shim (<1ms size+mtime check before launching agy)
agy-unlock shim install
agy-unlock shim uninstall

# External TOML rule overrides (survive upstream renames without recompiling)
agy-unlock rules export-template --out rules.toml
agy-unlock rules validate rules.toml
agy-unlock apply --rules rules.toml --dry-run
```

## Presets

| Preset | Context Clamp (`--context-limit`) | Per-File Rule Cap (`--rule-file-bytes`) | Rules Budget (`--rules-budget`) |
| --- | ---: | ---: | ---: |
| Stock | `256,000` tokens (+ remote experiment override) | `24,000` B (`24 KB`) | `20,000` tokens |
| `balanced` | `512,000` tokens | `262,144` B (`256 KiB`) | `65,536` tokens |
| `extended` (default) | `734,000` tokens | `1,048,576` B (`1 MiB`) | `131,072` tokens |
| `max` | `820,000` tokens | `2,097,152` B (`2 MiB`) | `196,608` tokens |

- Individual toggles: `--no-context`, `--no-rule-file`, `--no-rules-budget`, `--keep-remote-checkpoint-override`, `--keep-remote-budget-override`, `--force`.
- Opt-in extras (off by default): `--workflow-file-bytes`, `--customizations-budget`.
- **CLI native env hint**: `agy` CLI `1.5.24` also supports `AGY_CLI_AUTO_COMPACT_OVERRIDE` (accepts tokens like `734000` or percentages like `75%`); `agy-unlock status` detects and reports it.

## Verification Matrix

| Platform / Arch | Format | Status |
| --- | --- | --- |
| Windows `x86_64` | PE32+ | **Verified on live binaries** (Antigravity Desktop `44.9.1` & `agy` CLI `1.5.24`, Go `1.28-RC01`, including bit-exact restore returning valid `CN=Google LLC` Authenticode signature) |
| Linux `x86_64` / `aarch64` | ELF64 | Verified via instruction encoder/decoder + synthetic Go `gopclntab` fixtures + CI build (live feedback welcome) |
| macOS `aarch64` / `x86_64` | Mach-O / Universal Fat | Verified via format parser + instruction encoder/decoder + CI build (includes automatic ad-hoc `codesign` & full backup) |

## State Directory & Exit Codes

- State directory defaults to `~/.agy-unlock` (override via `AGY_UNLOCK_HOME`).
- Exit codes: `0` success · `1` general error · `2` strict rule validation failed (no bytes modified) · `3` target file locked · `4` no targets found · `5` unsupported format / missing `gopclntab` · `6` undo journal mismatch or corruption.

## License

[MIT](LICENSE)
