# AI 辅助安装与配置指南 / AI-Assisted Setup

把下面这段话直接发给任意带终端工具的 AI 助手（Claude Code、Codex、Antigravity 等）：

> 帮我安装 GitHub 仓库 `whiteboxlab/agy-unlock`：
> 1. 优先从 Release 下载对应系统架构的静态二进制并校验 SHA-256（如果当前网络无法直连 Release，则克隆后用 `cargo build --release --locked` 编译），放到用户 PATH 目录（Windows：`~/.local/bin/agy-unlock.exe`，macOS/Linux：`~/.local/bin/agy-unlock`）。
> 2. 先跑 `agy-unlock status` 和 `agy-unlock apply --dry-run` 给我看当前状态与将修改的位点。
> 3. 确认无误后直接执行 `agy-unlock apply`（支持运行中热替换，绝不强杀正在运行的软件）、`agy-unlock plugin install`（如装有桌面端）和 `agy-unlock shim install`（如装有 `agy` CLI），然后提醒我手动重启 Antigravity 生效。

## Agent 执行清单

1. **检查安装**：`agy-unlock --version`
2. **只读核查**：`agy-unlock status --json`
3. **预演校验**：`agy-unlock apply --preset extended --dry-run --json`
4. **运行中直接热写入**：`agy-unlock apply --preset extended`（Windows 经 NTFS 同目录改名 `.agy-old` 原子热替换、Unix 走 POSIX `rename`，不强关进程；桌面端提示用户方便时手动重启生效，新开的 `agy` CLI 终端立即生效）
5. **开启自动续补**：
   - 桌面端：`agy-unlock plugin install`（原生 `AUX_PANE` 右侧面板 + 更新后静默后台热续补并提醒重启 + 本机 `127.0.0.1` CDP 轻提示；传 `--no-cdp` 跳过，`agy-unlock cdp disable` 随时撤回）
   - CLI：`agy-unlock shim install`（每次运行 `agy` 前 `<1ms` 检测更新并在启动前自动续补，纯 CLI 用户零手动干预）
6. **无损还原**：`agy-unlock restore`（同样支持运行中热还原，逐字节校验恢复官方原始签名，重启后生效）
