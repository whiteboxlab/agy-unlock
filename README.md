# agy-unlock

**Clean-room 上下文压缩阈值与规则体积预算调整工具，同时支持 Antigravity 桌面端（`language_server`）与 `agy` CLI。**

纯 Rust 单文件静态二进制，零运行时依赖（无需安装 Go / Python / Node）。通过直接解析 Go `gopclntab` 与真实指令解码（`iced-x86` / ARM64 定长编解码）定位阈值常量，绝不靠硬编码全包路径或死字节偏移硬改；配合几 KB 大小的无损 Undo Journal，支持档位热切换、逐 bit 校验恢复原版厂商签名，以及可选的后台静默自动续补。

[English README](README.en.md) · [AI 辅助安装](docs/ai-install.md)

> **安全边界与免责声明**
>
> - 本工具**只调整本地上下文自动压缩钳制上限与规则/自定义配置截断阈值**，内置硬性安全黑名单（含外置 TOML 规则校验），**绝不修改**鉴权、计费、配额倍率、权限控制、沙箱或安全过滤逻辑。
> - 修改可执行文件会使原版厂商代码签名失效（macOS 会在原子替换前自动执行 `codesign --force --sign -` 并强制保留整包备份）；运行 `agy-unlock restore` 可逐 bit 校验恢复原始签名文件。
> - 修改闭源客户端二进制可能与上游服务条款冲突，请自行评估并承担风险；本仓库不包含任何原版二进制片段或反编译源码。

---

## 为什么重写一个

- **同时覆盖桌面端和 CLI**：自动发现 Antigravity Desktop（`language_server`）与 `agy` CLI，兼容两者之间的方法名分化（例如 `computeTruncatedCustomizations` 与 `applyTruncation`）。
- **抗升级、零猜测**：不依赖易碎的全包路径和固定偏移；用 `iced-x86` 的 `get_constant_offsets()` 精确取立即数偏移，改后整条指令二次反汇编回环校验；支持别名链、结构化回退匹配和外置 TOML 规则覆盖包（`--rules`）。
- **小窗口模型不被撑爆**：上下文补丁改的是 `utils.GetCheckpointConfig` 里的 `min(window - reserve, 256000)` 硬钳制，200K 原生窗口的模型依然按自身窗口安全压缩，不会越界报错。
- **不堆 500 MB `.bak` 垃圾**：修改两个 ~250 MB 文件实际只动几十字节，默认存几 KB 的 JSON Undo Journal（保留原/新完整 SHA-256 与每个 hunk 原字节），支持直接热切档位，回滚时逐 bit 校验原版 SHA-256（也可加 `--full-backup` 额外存整包）。
- **应对频繁自动更新**：默认不常驻，提供 `watch` 和 `service install`（Windows 隐藏 XML 计划任务 / macOS `launchd` / Linux `systemd --user`），检测到更新后等待写入稳定；空闲时原子重打，运行中被占用则记为 `pending` 等待退出后静默补齐，**绝不强杀正在跑的会话**。
- **严格全量原子**：默认 `all-or-nothing`，任一启用规则漂移或多重命中即零改动退出并输出诊断（如需跳过漂移项可显式加 `--allow-partial`）。

---

## 快速安装

### AI 一键代装

把下面这句话复制给你的 AI 助手（详见 [docs/ai-install.md](docs/ai-install.md)）：

> 安装 GitHub 仓库 `whiteboxlab/agy-unlock`（优先从 Release 下载对应系统架构二进制并校验 SHA-256，无包时用 `cargo build --release --locked` 编译），然后先跑 `agy-unlock status` 和 `agy-unlock apply --dry-run` 给我看 diff，不要强杀我当前正在使用的 IDE。

### 脚本安装（Release 预编译包）

**Windows（PowerShell）**

```powershell
irm https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.ps1 | iex
```

**macOS / Linux**

```bash
curl -fsSL https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.sh | bash
```

### 从源码编译（需要 Rust 1.80+）

```bash
git clone https://github.com/whiteboxlab/agy-unlock.git
cd agy-unlock
cargo build --release --locked
```

产物位于 `target/release/agy-unlock`（Windows 为 `target\release\agy-unlock.exe`）。

---

## 快速上手

默认输出极简人话并附下一步引导（中英自动识别，`--lang zh|en` 可切；加 `-v` 看底层汇编、偏移和 SHA-256；加 `--json` 给脚本/AI 调用）。

```bash
# 最简单：无参数运行，进入引导菜单一步步完成
agy-unlock

# 一键关闭 Antigravity、打补丁并自动重开（约 3 秒，自动保留 agy-capsule 所需 CDP 端口）
agy-unlock relaunch

# 查看当前状态
agy-unlock status

# 手动退出 IDE 后直接解锁 / 切换档位
agy-unlock apply
agy-unlock apply --preset max
agy-unlock apply --dry-run -v

# 随时无损还原原版（恢复官方签名）
agy-unlock restore
```

### 更新后自动续补（专为「应用内点更新 → Restart」设计）

- **桌面端（原生 Sidecar 插件，0 常驻内存）**：装在 `~/.gemini/config/plugins/agy-unlock/`，客户端更新不会被删；每次点「更新并重启」打开新版后自动触发一次，跑完即退：

```bash
# 弹窗确认模式（推荐）：更新重启后弹窗点「是」，3 秒补完自动重开；首次/变更时弹静音桌面轻提示确认生效上限
agy-unlock plugin install

# 全自动模式：更新重启后自动补完重开一次（按 SHA-256 防重启死循环）
agy-unlock plugin install --auto

# 轻提示策略：on-change（默认，不刷屏）/ always（每次启动）/ off（关闭）
agy-unlock plugin install --notify always
agy-unlock plugin notify-test

# 查看 / 卸载插件
agy-unlock plugin status
agy-unlock plugin uninstall
```

- **`agy` CLI（`<1ms` Shell 包装）**：每次运行 `agy` 前仅比对文件大小与修改时间，更新了才先补再跑：

```bash
agy-unlock shim install
agy-unlock shim uninstall
```

- **可选定时任务**（仅适合无人值守/脚本环境）：`agy-unlock service install --interval-minutes 30` / `uninstall`。

### 外置规则覆盖包（上游改名时免重编译）

```bash
agy-unlock rules export-template --out rules.toml
agy-unlock rules validate rules.toml
agy-unlock apply --rules rules.toml --dry-run
```

---

## 预设档位与补丁项

| 档位 | 上下文钳制（`--context-limit`） | 单规则文件上限（`--rule-file-bytes`） | 总规则预算（`--rules-budget`） |
| --- | ---: | ---: | ---: |
| 原版默认 | `256,000` tokens（且可被远端实验覆盖缩小） | `24,000` B（`24 KB`） | `20,000` tokens |
| `balanced` | `512,000` tokens | `262,144` B（`256 KiB`） | `65,536` tokens |
| `extended`（默认） | `734,000` tokens | `1,048,576` B（`1 MiB`） | `131,072` tokens |
| `max` | `820,000` tokens | `2,097,152` B（`2 MiB`） | `196,608` tokens |

- 独立开关：`--no-context`、`--no-rule-file`、`--no-rules-budget`、`--keep-remote-checkpoint-override`、`--keep-remote-budget-override`、`--force`。
- 可选扩展项（默认关闭）：`--workflow-file-bytes`（workflow 文档截断上限）、`--customizations-budget`（skills / workflows / MCP 工具总预算，独立于 rules 预算）。
- **CLI 原生环境变量提示**：`agy` CLI `1.5.24` 内置 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（支持 token 数如 `734000` 或百分比如 `75%`），`agy-unlock status` 会自动检测并提示。

---

## 核心规则与平台验证状态

| 规则 ID | 作用 | 目标函数（后缀匹配） |
| --- | --- | --- |
| `checkpoint_clamp` | 抬高 256K 自动压缩钳制上限（3 处 `imm32`） | `utils.GetCheckpointConfig` |
| `checkpoint_override_guard` | 跳过远端 `checkpoint-variant` 实验覆盖分支（1 处 `jne -> nop`） | `config.applyFeatureProviderCheckpointOverrideConfig` |
| `rule_file_global` | 抬高全局规则文件截断上限（`24,000` B） | `customizations.(*Manager).readGlobalRules` |
| `rule_file_workspace` | 抬高工作区规则文件截断上限（`24,000` B） | `customizations.(*Manager).parseRuleFile` |
| `rules_budget_enforce` | 抬高总规则预算默认值（第 2 个 `20,000`，含结构化回退） | `customizations.(*Manager).computeTruncatedCustomizations` / `applyTruncation` |
| `rules_budget_report` | 同步 `GetTokenBase` 上报的 `RulesBudget`（第 2 个 `20,000`） | `language_server.(*Server).GetTokenBase` |

| 平台 / 架构 | 格式 | 验证状态 |
| --- | --- | --- |
| Windows `x86_64` | PE32+ | **真机二进制验证通过**（Antigravity Desktop `44.9.1` + `agy` CLI `1.5.24`，Go `1.28-RC01`，含无损回滚恢复有效 `CN=Google LLC` 签名） |
| Linux `x86_64` / `aarch64` | ELF64 | 指令编解码器 + 合成 Go `gopclntab` 夹具测试 + CI 构建验证（待实机反馈） |
| macOS `aarch64` / `x86_64` | Mach-O / Universal Fat | 解析器 + 指令编解码器 + CI 构建验证（待实机反馈；已内置自动 `codesign` 与整包备份） |

---

## 数据目录与退出码

- 默认状态目录：`~/.agy-unlock`（可通过环境变量 `AGY_UNLOCK_HOME` 重定向）。
- 退出码：`0` 成功 · `1` 一般错误 · `2` 严格规则校验失败（未改文件） · `3` 文件被运行中进程锁定 · `4` 未发现目标 · `5` 格式或 `gopclntab` 不支持 · `6` Undo Journal 校验/哈希不匹配。

---

## English Summary

**agy-unlock** is a clean-room, single-binary Rust tool for adjusting local context auto-compaction clamp thresholds and rule/customization truncation limits in both **Antigravity Desktop (`language_server`)** and **`agy` CLI**.

- **Zero runtime dependencies**: static native binary (no Go/Python/Node needed).
- **Instruction-accurate**: parses Go `gopclntab` (`1.16` / `1.18` / `1.20+`, tested on `go1.28-RC01`) directly and patches via `iced-x86` exact `ConstantOffsets` (plus clean-room ARM64 decoding/encoding) with round-trip re-decode checks, alias chains, structural fallback against method renames, and external TOML rule overrides (`--rules`).
- **Lossless KB-sized Undo Journal**: hot-switch presets directly and restore the exact vendor-signed binary bit-for-bit verified by full SHA-256 (no 500 MB `.bak` piles; optional `--full-backup`, automatic on macOS before ad-hoc `codesign`).
- **Strict safety scope**: never touches auth, billing, quotas, permissions, sandbox, or safety-filter code (enforced with a hard deny-list on external rule packs).
- **Update survival**: optional `watch` and OS native scheduled auto-heal (`service install`) re-apply your saved profile when the binary is idle and queue `pending` when locked without ever force-killing live sessions.

See [README.en.md](README.en.md) for the full English documentation.

## License

[MIT](LICENSE)
