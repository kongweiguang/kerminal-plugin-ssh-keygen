<!-- @author kongweiguang -->

# Kerminal SSH 密钥生成器插件（`kongweiguang.ssh-keygen`）

面向 Kerminal 的独立外部插件仓库，提供纯 GPUI 原生界面与 Rust Sidecar，用于本地生成、查看、派生、改密、安全保存并部署 OpenSSH 公私钥对。

## 核心能力

- **生成新密钥**：支持 `Ed25519`（默认）、`ECDSA (P-256 / P-384)`、`RSA (2048 / 4096)`，支持自定义注释与可选 OpenSSH 口令加密；展示 SHA-256 指纹与标准单行 OpenSSH 公钥。
- **安全保存与复制**：一键复制公钥和指纹；默认预填 `~/.ssh` 与对应算法文件名，支持 `~` 展开与引号清理；防误覆盖、拒符号链接、单步原子写入（Windows `MoveFileExW` / Unix `rename`），并在 Unix 下收紧为 `0600`、在 Windows 下收紧为当前用户独占 DACL。
- **可搜索主机一键部署**：复用 Kerminal 受控 `hosts.list`（含主机名、用户名、IP、非 22 端口与分组名）与 `ssh.exec` Host API，经 Base64 编码（兼容 GNU/BusyBox/BSD）幂等写入远端 `~/.ssh/authorized_keys`，追加前自动补齐缺失的末尾换行符。
- **本地已有密钥**：打开面板自动只读扫描 `~/.ssh` 常规密钥文件（跳过 `known_hosts*`、`config*`、`authorized_keys*`、临时文件与符号链接），聚合配对私钥与 `.pub` 公钥；有 `.pub` 时免口令即可直接查看指纹、复制公钥并部署到 SSH 主机；按需解密本地私钥以导出 `.pub` 或修改本机私钥保护口令与注释。

## 本地开发、验收与打包

本仓库通过 `.kerminal-sdk` 引用 Kerminal SDK（本地开发机使用指向 `..\kerminal-gpui` 的目录联接 / Junction，CI 发布时检出对应提交到 `.kerminal-sdk/`）：

```powershell
# 首次拉取后若尚未准备 .kerminal-sdk（Windows 示例）
New-Item -ItemType Junction -Path .kerminal-sdk -Target ..\kerminal-gpui

# 1. 格式、静态检查与全量测试（含端到端 JSON-RPC 与系统 ssh-keygen 互通）
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# 2. 使用 Kerminal 纯 Rust CLI 执行构建、校验、协议一致性与打包（Windows x86_64 示例）
$cli = '..\kerminal-gpui\target\debug\kerminal-plugin.exe'
& $cli build --platform windows-x86_64
& $cli check
& $cli conformance .kerminal\build\bin\sidecar.exe --id kongweiguang.ssh-keygen --version 0.1.0
& $cli package --platform windows-x86_64

# 3. 本地隔离热重载预览
& $cli dev --kerminal ..\kerminal-gpui\target\debug\kerminal.exe
```

打包产物位于 `.kerminal/packages/kongweiguang.ssh-keygen-0.1.0-windows-x86_64.kplugin`，可在 Kerminal 「设置 → 扩展 → 从文件安装…」中安装并重启生效。
