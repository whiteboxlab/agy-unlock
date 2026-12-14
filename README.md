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
  <a href="#快速开始">快速开始</a> ·
  <a href="#应用内原生界面">应用内面板</a> ·
  <a href="#架构与工作原理">工作原理</a> ·
  <a href="#档位预设与修改位点">档位与位点</a> ·
  <a href="#命令速查">命令速查</a> ·
  <a href="#常见问题">常见问题</a> ·
  <a href="README.en.md"><strong>English</strong></a>
</p>

</div>

---

Antigravity 桌面端（`language_server`）与 `agy` CLI 在本地写死了三道默认阈值：上下文到达 **256K tokens** 触发自动压缩、单个规则文件超过 **24 KB** 截断、全部规则合计超过 **20K tokens** 丢弃，而且远端配置还会覆写本地回退值。

**agy-unlock** 是一个纯 Rust 编写的静态单文件工具（Windows x64 仅 **2.31 MB**，零运行时依赖），直接定位 Go 符号表并原地重编码这几处本地阈值指令。默认 `extended` 档位只改 **10 处指令 / 34 字节**，生成约 **3.7 KB** 的 JSON 回滚日志，随时可以逐字节恢复官方原始签名。所有状态查看、档位切换与更新提醒都直接嵌在 Antigravity 窗口内部，支持运行中无感热替换，绝不强关软件。

<div align="center">
  <img src="assets/showcase-antigravity.png" alt="Antigravity 桌面端运行效果：右侧原生 agy-unlock 极简侧栏面板、右下角淡出轻提示与底栏 734K 已生效状态文字" width="100%" />
  <p><sub>Antigravity 桌面端实际界面效果：右侧原生 AUX_PANE 侧栏面板、底栏无框「734K 已生效」提示与右下角自动淡出轻提示</sub></p>
</div>

---

## 快速开始

### 方式一：发给 AI 助手自动安装

把下面这段话直接发给 Claude Code、Codex、Antigravity 等带终端能力的 AI 助手（详细步骤见 [docs/ai-install.md](docs/ai-install.md)）：

```text
帮我安装 whiteboxlab/agy-unlock：从 GitHub Release 下载对应系统的压缩包并校验 SHA-256，放到 PATH 目录后先运行 agy-unlock status 和 agy-unlock apply --dry-run 给我看结果；如果桌面端正在运行，给我一条外部终端可复制执行的单行命令。
```

### 方式二：一键安装脚本（自动校验 SHA-256）

**Windows（PowerShell）**

```powershell
irm https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.ps1 | iex
```

**macOS / Linux**

```bash
curl -fsSL https://raw.githubusercontent.com/whiteboxlab/agy-unlock/main/install.sh | bash
```

### 方式三：从源码编译

```bash
git clone https://github.com/whiteboxlab/agy-unlock.git
cd agy-unlock
cargo build --release --locked
```

### 安装后执行

直接输入 `agy-unlock` 会进入中英文交互引导菜单，也可以按顺序执行下面几条命令：

```powershell
# 1. 直接应用默认 extended 档位（734K / 1 MiB / 128K），软件开着也能热替换写入
agy-unlock apply

# 2. 开启原生应用内右侧面板、更新自动热续补与本机 127.0.0.1 CDP 提示（纯 CLI 用户可跳过）
agy-unlock plugin install

# 3. 为 agy CLI 开启启动前 <1ms 更新检测与自动续补（重开终端后生效）
agy-unlock shim install
```

> 写入补丁后不会强关你的软件：桌面端在你方便时**手动重启 Antigravity** 即可生效（旧文件会在下次启动时自动清理）。

#### 纯 `agy` CLI 用户（不装桌面端）

```powershell
# 1. 直接热补丁 agy CLI（即使后台开着别的 agy 会话也能写入，新会话立即生效）
agy-unlock apply --only cli

# 2. 开启启动前 <1ms 自动续补（重开终端生效；遇到 agy 更新自动补好并在 stderr 输出一行提示）
agy-unlock shim install
```

---

## 核心特性

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>双端同源支持</strong><br />
      同时自动发现并调整 Antigravity 桌面端（<code>language_server</code>）与 <code>agy</code> CLI，支持 x86-64 与 ARM64 双架构，完整覆盖 PE64、Mach-O Universal 与 ELF64。
    </td>
    <td width="50%" valign="top">
      <strong>远端覆写分支一并处理</strong><br />
      同步改写 <code>applyFeatureProviderCheckpointOverrideConfig</code> 的条件跳转，并将 <code>RulesBudget</code> / <code>CustomizationsBudget</code> 的 <code>jle</code> 改为 <code>jmp</code>，实测 82.4 KB 全局与工作区规则可全量注入、会话推进至 713.9K / 734.0K 不触发提前压缩。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>3.7 KB 无损日志与热切档位</strong><br />
      记录原始与补丁 SHA-256 及每处 hunk 的精确字节，免去数百 MB <code>.bak</code> 副本。切换档位时直接基于原始基线重算；执行 <code>agy-unlock restore</code> 逐字节恢复并校验厂商数字签名。
    </td>
    <td width="50%" valign="top">
      <strong>全有或全无写入与结构回退</strong><br />
      全部规则通过位宽、偏移与防重叠校验后才通过临时文件原子替换；任一规则漂移则零字节中止（可显式传 <code>--allow-partial</code>）。上游方法改名时自动启用调用图结构回退定位。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>应用内原生面板</strong><br />
      纯 Rust 内嵌本地 HTTP 服务接入 Antigravity <code>SIDECAR_UI_ENTRYPOINT_AUX_PANE</code>，跟随宿主明暗主题，动态更新标签标题（<code>734K</code> / <code>需续补</code>），支持中英切换、一键换档与两步确认还原。
    </td>
    <td width="50%" valign="top">
      <strong>运行中无感热替换与纯 CLI 自动续补</strong><br />
      Windows NTFS 下将运行中的旧文件同目录改名让位（<code>.agy-old</code>）再原子落盘，Unix 走 POSIX <code>rename</code>——软件开着也能直接打好补丁，绝不强关 IDE，等你方便时手动重启即生效并自动清理旧文件。纯 <code>agy</code> CLI 用户可通过 <code>&lt;1ms</code> Shell Shim 在启动前自动检测续补。
    </td>
  </tr>
</table>

---

## 应用内原生界面

`agy-unlock plugin install` 会把插件清单与 `logo.svg` 写入 `~/.gemini/config/plugins/agy-unlock/`，无损合并 `~/.gemini/config/config.json`（保留其余插件与配置项）。整套界面运行在 Antigravity 窗口内部，包含两层：

1. **原生侧栏面板（开箱即用，无需 CDP）**：由 `agy-unlock sidecar` 在 `127.0.0.1:$ANTIGRAVITY_SIDECAR_WEB_PORT` 提供服务并校验 `X-Sidecar-Token`。面板通过官方 `theme-change` CSS 变量自动适配暗色/浅色主题，无框单色极简排版，直出三项生效上限（`734K / 1 MiB / 128K`）、档位切换、客户端状态、设置开关与两步确认还原。
2. **窗口内 CDP 轻提示（随 `plugin install` 默认开启）**：安装插件时会自动为桌面 / 开始菜单 / 任务栏快捷方式配置仅监听本机的 `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1`（传 `--no-cdp` 可跳过，随时可用 `agy-unlock cdp disable` 撤回；若当时未开，侧栏也会显示「开启窗口提示」一键按钮）。通过纯 Rust WebSocket 注入 Shadow DOM 隔离的轻量提示：
   - **就绪与生效轻提示 Toast**：开启自动续补时，检测到更新会在后台静默把补丁热写入磁盘并弹出 `新版补丁已打好 · 手动重启 Antigravity 即可生效`；重启回来后淡出生效提示 `734K 已生效`（默认 `on-change`，可切 `always` / `off`）。
   - **手动更新操作条**：在面板关闭自动续补时，更新后只在右下角浮出轻提示条，点「立即打补丁」同样直接在后台热写入磁盘，绝不强关你的工作窗口。
   - **底栏状态文字**：在输入框底栏模型选择器旁以无框极简细字显示 `734K 已生效` / `待重启生效` / `已更新 · 点此补丁` / `原版 256K`（悬停展开三项上限，支持点卡片右上角「隐藏」直接关闭，随时可在右侧面板重新开启；内建 `MutationObserver` 防止重渲染闪烁），与 `agy-capsule` 正常共存。

<div align="center">
  <img src="assets/panel-modes.png" alt="暗色主题、浅色主题、更新待续补态及三种本机 CDP 浮层" width="100%" />
  <p><sub>上：原生 AUX_PANE 面板三种状态（暗色 / 浅色自动适配 / 热写入待重启）　下：可选本机 CDP 窗口内浮层组件</sub></p>
</div>

---

## 架构与工作原理

<div align="center">
  <img src="assets/architecture.svg" alt="agy-unlock 架构与无损自愈链路" width="100%" />
</div>

1. **容器与切片解析**：基于 `object` 读取 PE64、Mach-O（含 Universal Fat 逐切片处理）与 ELF64 的 `.text` 节区与签名目录。
2. **Go 符号表定位**：内置 Go 1.20+ `gopclntab` 解析器（magic `0xFFFFFFF1`），当 `textStart == 0` 时自动从 `moduledata` / `.text` 恢复基址（已实测 Google 内部 `go1.28-20261102-RC01`）。
3. **双架构指令重编码**：
   - **x86-64**：使用 `iced-x86` 完整反汇编目标函数，通过 `get_constant_offsets()` 精确锁定 `imm32` 字节偏移，拒绝 `imm8` 窄指令与有符号溢出；支持短跳转 `jle`（`7E` → `EB`）与近跳转 `jle rel32`（`0F 8E` → `E9 + 90`）原地重编码。
   - **ARM64**：解码 `MOVZ` / `MOVZ+MOVK` 32 位立即数对（单条 `MOVZ` 严格校验 16 位移位对齐，无法编码时直接报错中止），以及 `CBNZ` / `B.LE` 分支指令。
4. **原子替换与规则修订号**：先在状态目录写入临时文件校验完整 SHA-256，再调用 `MoveFileExW`（Windows）或 `rename`（Unix）原地替换。日志独立记录 `rules_rev` 修订号，纯 UI 或 CLI 版本更新时不会误报规则更新。

> 规则引擎内置明确的范围与数值边界校验，只定位并修改下表列出的上下文压缩与规则截断位点；通过 `--rules <file.toml>` 加载的外部规则包同样经过这套校验。

---

## 档位预设与修改位点

### 内置档位

| 档位 | 上下文自动压缩上限 | 单规则文件上限 | 规则总 Token 预算 | ARM64 单 `MOVZ` 对齐 | 说明 |
| --- | ---: | ---: | ---: | :---: | --- |
| 原版默认 | `256,000` | `24,000 B` | `20,000` | — | 官方出厂值 |
| `balanced` | `512,000` | `256 KiB` | `64K` (`65,536`) | 是 | 适度扩容 |
| **`extended`（默认）** | **`734,000`** | **`1 MiB`** | **`128K` (`131,072`)** | **是** | 日常主力档位 |
| `max` | `820,000` | `2 MiB` | `192K` (`196,608`) | 是 | 超长会话 / 大规则库 |

也支持任意自定义数值（均带安全上下界检查）：

```powershell
agy-unlock apply --context-limit 768000 --rule-file-bytes 1048576 --rules-budget 131072
```

### 修改位点（6 核心 + 3 可选）

| 规则 ID | 目标 Go 符号后缀 | 默认值 / 指令 | 作用 | 默认启用 |
| --- | --- | --- | --- | :---: |
| `checkpoint_clamp` | `utils.GetCheckpointConfig` | 3× `256,000` (`0x3E800`) | 抬高上下文自动压缩上限（200K 等小窗模型仍受自身窗口限制） | 核心 |
| `checkpoint_override_guard` | `config.applyCheckpointExperimentOverride` / `applyFeatureProviderCheckpointOverrideConfig` | `je → jmp` / `jne → nop; nop` | 跳过远端 checkpoint 实验覆写（支持双极性与改名回退） | 核心 |
| `rule_file_global` | `customizations.(*Manager).readGlobalRules` | `24,000` B | 抬高全局规则单文件截断上限 | 核心 |
| `rule_file_workspace` | `customizations.(*Manager).parseRuleFile` | `24,000` B | 抬高工作区规则单文件截断上限 | 核心 |
| `rules_budget_enforce` | `customizations.(*Manager).computeTruncatedCustomizations` / `applyTruncation` | 第 2 处 `20,000` + `jle → jmp` | 抬高规则总预算并跳过远端覆写（支持调用图回退） | 核心 |
| `rules_budget_report` | `language_server.(*Server).GetTokenBase` | 第 2 处 `20,000` + `jle → jmp` | 同步 token 统计口径并跳过远端覆写 | 核心 |
| `workflow_file_limit` | `workflowSpecFromParsed` | `24,000` B | `--workflow-file-bytes` 抬高 workflow 单文件上限 | 可选 |
| `customizations_budget_enforce` | 同 `rules_budget_enforce` | 第 1 处 `20,000` + `jle → jmp` | `--customizations-budget` 抬高 skills/workflows/MCP 总预算 | 可选 |
| `customizations_budget_report` | `language_server.(*Server).GetTokenBase` | 第 1 处 `20,000` + `jle → jmp` | 同步 customizations 统计口径 | 可选 |

> `agy` CLI `1.5.24+` 本身也支持环境变量 `AGY_CLI_AUTO_COMPACT_OVERRIDE`（例如 `734000` 或 `75%`），`agy-unlock status -v` 会一并显示当前是否已设置。

---

## 命令速查

所有子命令均支持 `--json`（机器可读输出）、`-v` / `--verbose`（显示路径、SHA-256 与逐条反汇编 diff）和 `--lang zh|en`（默认自动识别系统语言）。

| 命令 | 说明 |
| --- | --- |
| `agy-unlock` | 无参数启动交互式引导菜单 |
| `agy-unlock status [-v] [--only ide\|cli]` | 查看桌面端、CLI、原生插件、CDP 浮层与 CLI Shim 状态（含待重启提示） |
| `agy-unlock apply [--preset <p>] [--dry-run] [--force]` | 应用或热切档位（支持运行中热替换，无需先关闭软件） |
| `agy-unlock restore [--dry-run] [--use-full-backup]` | 按 Undo Journal 逐字节还原官方签名原版（支持运行中热替换） |
| `agy-unlock plugin install [--prompt] [--toast on-change\|always\|off] [--no-badge]` | 安装原生右侧栏插件（默认更新后后台热续补并提醒重启，`--prompt` 改为仅提醒） |
| `agy-unlock plugin status \| uninstall` | 查看或彻底卸载插件并清理窗口内浮层 |
| `agy-unlock cdp enable \| disable \| status` | 开关快捷方式上的本机 `127.0.0.1` CDP 调试参数 |
| `agy-unlock shim install \| uninstall \| status` | 安装或移除 Shell Profile 里的 `<1ms` CLI 自动续补包装 |
| `agy-unlock inspect [--disasm <pattern>]` | 只读深度分析二进制切片、规则匹配状态与本地常量探测 |
| `agy-unlock watch [--once] [--interval 30]` | 监听二进制变化并在空闲时静默续补 |
| `agy-unlock service install \| uninstall \| status` | 可选系统定时任务（Task Scheduler / launchd / systemd） |
| `agy-unlock rules export-template \| validate <path>` | 导出或校验外部 TOML 规则覆盖包 |
| `agy-unlock doctor` | 一键排查发现目标、文件锁、签名工具与插件健康状态 |

<details>
<summary><strong>退出码与环境变量</strong></summary>

- `0`：成功
- `1`：配置 / I/O / 常规错误
- `2`：规则校验未匹配（严格模式下零字节改动）
- `3`：目标文件被独占锁定或所在目录无写入权限
- `6`：回滚日志校验失败或文件已被外部修改（零字节改动）
- `AGY_UNLOCK_HOME`：自定义状态与日志目录（默认 `~/.agy-unlock`）
- `AGY_UNLOCK_GEMINI_CONFIG`：自定义插件配置目录（默认 `~/.gemini/config`）

</details>

---

## 平台与验证状态

| 平台 / 架构 | Release 预编译 | 验证状态 |
| --- | :---: | --- |
| Windows `x86_64` | 是（`+crt-static`） | **实机全链路验证**：Desktop `v44.9.1`（`223 MB`）与 CLI `v1.5.30`（`300 MB`），10 hunks / 34 B，运行中 NTFS 热替换 + 还原后 Authenticode 签名恢复 `Valid` |
| Windows `aarch64` | 是 | GitHub Actions 交叉编译通过 |
| macOS `aarch64` / `x86_64` | 是 | GitHub Actions 编译通过 + 合成 ARM64 / x86-64 对抗测试覆盖（支持 `codesign` ad-hoc 重签） |
| Linux `x86_64` / `aarch64` | 是 | GitHub Actions 编译通过 + 24 项对抗测试全绿（含运行中热替换、双极性分支与延迟连接压测） |

---

## 常见问题

<details>
<summary><strong>抬高上限后，200K 上下文的小模型会报错吗？</strong></summary>

不会。`utils.GetCheckpointConfig` 里修改的是最大自动压缩钳制值，每个模型仍会先按自身的上下文窗口上限取较小值，200K 模型保持原有压缩边界。

</details>

<details>
<summary><strong>修改后的可执行文件数字签名会失效吗？怎么恢复？</strong></summary>

原地修改 34 字节后，Windows PE 的 Authenticode 签名会失效（macOS 会自动做 ad-hoc `codesign` 并保留完整备份）。随时执行 `agy-unlock restore`（或在右侧面板点两次「还原原版」），工具会用 `~3.7 KB` 的 Undo Journal 逐字节还原并校验 `SHA-256`，原始 `Google LLC` 签名会立刻恢复为 `Valid`（运行中热还原后重启生效）。

</details>

<details>
<summary><strong>Antigravity 自动更新后会怎样？</strong></summary>

官方更新会覆盖 `language_server`。如果你安装了 `agy-unlock plugin install`：
- 默认开启 `桌面端自动续补`：更新后首次打开时，后台在 ~1 秒内直接把新版补丁热写入磁盘（不强关应用），并在面板和轻提示告知你「补丁已打好，手动重启 Antigravity 即可生效」。
- 若在面板关闭该开关或安装时传 `--prompt`，则只在右侧面板显示 `待续补`（开启 CDP 时右下角出现操作条），等你手动点「立即打补丁」。
- 纯 `agy` CLI 用户安装 `agy-unlock shim install` 后，每次运行 `agy` 前 `<1ms` 自动检测，更新时直接在启动前补好并在 stderr 输出一行提示；未装 shim 时直接运行 `agy-unlock apply --only cli` 即可。
- 如果上游改动了指令结构导致规则未匹配，严格模式会直接中止并保持原版二进制零改动。

</details>

<details>
<summary><strong>会和 agy-capsule 冲突吗？</strong></summary>

不会。两者都复用 Antigravity 自身的 `127.0.0.1` 随机端口 CDP 参数（`--remote-debugging-port=0`）。`agy-unlock plugin install` 会自动保留该参数，`plugin uninstall` 也不会移除已有快捷方式参数；底栏状态文字使用独立属性 `data-agy-unlock-pill` 追加在模型选择器旁边，也可以随时在悬停卡片或右侧面板里隐藏。

</details>

<details>
<summary><strong>如何彻底卸载并还原？</strong></summary>

```powershell
agy-unlock plugin uninstall
agy-unlock shim uninstall
agy-unlock cdp disable      # 仅当你之前手动开启过 CDP 时需要
agy-unlock restore
```

随后手动重启 Antigravity，再删除 `~/.local/bin/agy-unlock.exe`（或 macOS/Linux 下的 `~/.local/bin/agy-unlock`）与 `~/.agy-unlock/` 即可。

</details>

---

## English Summary

**agy-unlock** is a standalone Rust binary (`2.31 MB` on Windows x64, zero runtime dependencies) for tuning local context auto-compaction and rules truncation limits in both **Antigravity Desktop** (`language_server`) and **`agy` CLI** — raising the stock `256K` context / `24 KB` single rule / `20K` rules budget ceilings to `734K` / `1 MiB` / `128K` (or `512K` / `820K` / custom) while updating **10 hunks / 34 bytes** with a `~3.7 KB` lossless JSON undo journal for bit-exact signature restoration.

It ships with zero-kill in-place hot-patching (renames running Windows executables aside to `.agy-old` and cleans them up on next start; atomic POSIX `rename` on macOS/Linux), a native Antigravity `SIDECAR_UI_ENTRYPOINT_AUX_PANE` panel (dark/light theme adaptive), optional loopback CDP in-app toast / footer status, and a `<1ms` shell shim for `agy` CLI.

Full English documentation: **[README.en.md](README.en.md)**.

---

## 许可与声明

基于 [MIT License](LICENSE) 开源。`Antigravity` 为 Google LLC 商标，本项目为 [WhiteBox](https://github.com/whiteboxlab) 独立维护的开源工具。修改本地可执行文件前建议确认符合你的使用环境要求，并可通过 `agy-unlock restore` 随时无损回滚。
