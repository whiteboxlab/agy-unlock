# AI 辅助安装与配置指南 / AI-Assisted Setup

把下面这段话直接发给任意带终端工具的 AI 助手（Claude Code、Codex、Antigravity 等）：

> 帮我安装 GitHub 仓库 `whiteboxlab/agy-unlock`：
> 1. 优先从 Release 下载对应系统架构的静态二进制并校验 SHA-256（如果当前网络无法直连 Release，则克隆后用 `cargo build --release --locked` 编译），放到用户 PATH 目录（Windows：`~/.local/bin/agy-unlock.exe`，macOS/Linux：`~/.local/bin/agy-unlock`）。
> 2. 先跑 `agy-unlock status` 和 `agy-unlock apply --dry-run` 给我看当前状态与将修改的位点，不要在 IDE 内置终端里强杀宿主进程。
> 3. 如果桌面端 `language_server` 正在运行，给我一条外部终端可复制执行的单行命令完成 `plugin install`、`shim install` 和 `relaunch`（`v0.3.0` 全部 UI 都在 Antigravity 右侧原生面板与可选 CDP 浮层内，无系统弹窗）。

## Agent 执行清单

1. **检查安装**：`agy-unlock --version`
2. **只读核查**：`agy-unlock status --json`
3. **预演校验**：`agy-unlock apply --preset extended --dry-run --json`
4. **安全应用**：
   - 未运行的 `agy` CLI：`agy-unlock apply --only cli --preset extended`
   - 正在运行的桌面端：切勿在当前 Antigravity 会话内部直接 `kill` 宿主 `language_server`（默认会拦截祖先链）。在外部终端执行 `agy-unlock relaunch`（约 3 秒自动关闭、打补丁并通过已固定 `.lnk` 快捷方式重开，避免 Win11 任务栏双图标）。
5. **开启应用内自愈插件与 CLI 续补**：
   - `agy-unlock plugin install`（安装原生 `AUX_PANE` 右侧面板，零系统弹窗）
   - `agy-unlock cdp enable`（可选，仅监听 `127.0.0.1` 随机端口，启用窗口内淡出轻提示、更新操作条与底栏 `734K` 胶囊）
   - `agy-unlock shim install`（`<1ms` 检测 `agy` CLI 更新并自动续补）
6. **无损还原**：`agy-unlock restore` 或 `agy-unlock relaunch --restore`（逐字节校验恢复官方原始签名）
