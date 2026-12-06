# AI 辅助安装与配置指南 / AI-Assisted Setup

把下面这段话直接发给任意带终端工具的 AI 助手（Claude Code、Codex、Antigravity 等）：

> 帮我安装 GitHub 仓库 `whiteboxlab/agy-unlock`：
> 1. 优先从 Release 下载对应系统架构的静态二进制并校验 SHA-256（如果没有对应 Release 或下载失败，则用 `cargo build --release --locked` 从源码编译），放到用户 PATH 目录（Windows 放 `~\.local\bin\agy-unlock.exe`，macOS/Linux 放 `~/.local/bin/agy-unlock`）。
> 2. 先跑 `agy-unlock status` 和 `agy-unlock apply --dry-run` 给我看将要修改的位点和字节 diff，不要强杀我当前正在使用的 IDE 会话。
> 3. 如果桌面端 `language_server` 正在运行导致文件被占用，先只给我一条关闭 Antigravity 后在外部终端执行的单行命令，同时可以询问我是否开启 `agy-unlock service install` 后台静默自动续补。

## Agent 执行清单

1. **检查安装**：`agy-unlock --version`
2. **只读核查**：`agy-unlock status --json`
3. **预演校验**：`agy-unlock apply --preset extended --dry-run --json`
4. **安全应用**：
   - 未锁定的目标（如未运行的 `agy` CLI）：`agy-unlock apply --only cli --preset extended`
   - 已被当前 IDE 锁定的 `language_server`：切勿在 IDE 内置终端里强杀宿主进程（`agy-unlock` 默认也会拦截针对自身祖先链的 `--kill`）。要么用 `--defer` 排队并让用户关闭 IDE 后自动/手动补齐，要么输出外部终端单行命令。
5. **可选自动续命**：`agy-unlock service install --interval-minutes 5`
6. **无损还原**：`agy-unlock restore`（逐 bit 校验恢复原版厂商签名）
