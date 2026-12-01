//! 跨平台 SSH 密钥安全落盘、读取与文件权限收紧模块。
//!
//! 写入流程严格校验文件名与符号链接，支持 `~` 家目录展开与 Windows 引号清理，默认禁止静默覆盖已有密钥；
//! 私钥文件在 Unix 下以 `0600` 权限创建，在 Windows 下通过 `MoveFileExW` 单步原子替换并应用当前用户独占 DACL，
//! 满足 OpenSSH 客户端对私钥权限的严格检查。
//!
//! @author kongweiguang

use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::keygen::{inspect_public_key, probe_private_key_header};

/// 读取本地私钥文件的字节上限（256 KiB），避免误选超大二进制文件占满进程内存。
const MAX_PRIVATE_KEY_FILE_BYTES: usize = 256 * 1024;
/// 读取本地 `.pub` 公钥文件的字节上限（64 KiB），避免误选大文本文件影响响应。
const MAX_PUBLIC_KEY_FILE_BYTES: usize = 64 * 1024;
/// 本地 `~/.ssh` 单层扫描最多返回的逻辑密钥条目数，低于宿主动态下拉上限（500）。
const MAX_SCANNED_LOCAL_KEYS: usize = 200;
/// 宿主动态下拉单条 `value` 的最大 UTF-8 字节长度约束。
const MAX_SELECT_OPTION_VALUE_BYTES: usize = 512;
/// 单次进程内生成临时文件名的递增序号，避免并发保存冲突。
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 存储操作的结构化错误；区分已存在冲突与普通错误，便于界面按上下文给出准确指引。
///
/// @author kongweiguang
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageError {
    AlreadyExists(PathBuf),
    Message(String),
}

impl StorageError {
    /// 构造带固定提示前缀的 I/O 错误说明。
    ///
    /// @author kongweiguang
    fn io(action: &str, error: std::io::Error) -> Self {
        Self::Message(format!("{action}：{error}"))
    }

    /// 渲染面向有「允许覆盖」复选框的保存场景的用户提示。
    ///
    /// @author kongweiguang
    pub fn message_with_overwrite_hint(&self) -> String {
        match self {
            Self::AlreadyExists(path) => format!(
                "文件已存在：{}（如需替换请勾选“允许覆盖已存在的文件”）",
                path.display()
            ),
            Self::Message(msg) => msg.clone(),
        }
    }

    /// 渲染面向无覆盖开关的快捷导出场景（如 Tab 2 直接导出 `.pub`）的用户提示。
    ///
    /// @author kongweiguang
    pub fn message_for_export(&self) -> String {
        match self {
            Self::AlreadyExists(path) => format!(
                "公钥文件已存在：{}（如需替换或另存，请使用下方“修改本地私钥保护口令 / 注释”）",
                path.display()
            ),
            Self::Message(msg) => msg.clone(),
        }
    }
}

/// 密钥文件保存结果，返回最终写入路径供界面反馈。
///
/// @author kongweiguang
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SavedKeyPaths {
    pub private_path: Option<PathBuf>,
    pub public_path: Option<PathBuf>,
}

/// 返回用户默认的 `~/.ssh` 目录路径字符串；无法确定家目录时返回空串交由用户选择。
///
/// @author kongweiguang
pub fn default_ssh_dir() -> String {
    dirs::home_dir()
        .map(|home| home.join(".ssh").to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// 生成默认 SSH 密钥注释（`<user>@<host>`），仅从环境变量读取，不阻塞或发起网络调用。
///
/// @author kongweiguang
pub fn default_comment() -> String {
    let user = env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "user".into());
    let host = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".into());
    let clean_user = user.trim();
    let clean_host = host.trim();
    if clean_user.is_empty() && clean_host.is_empty() {
        String::new()
    } else if clean_host.is_empty() {
        clean_user.to_owned()
    } else if clean_user.is_empty() {
        clean_host.to_owned()
    } else {
        format!("{clean_user}@{clean_host}")
    }
}

/// 规范化用户输入路径：清理首尾空白与 Windows「复制文件地址」带入的成对引号，并展开前导 `~`。
///
/// 若用户输入 `~` 但无法确定家目录，显式报错而非在当前工作目录创建字面量 `~` 目录。
///
/// @author kongweiguang
pub fn normalize_user_path(raw: &str) -> Result<PathBuf, StorageError> {
    let mut text = raw.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        text = text[1..text.len() - 1].trim();
    }
    if text.is_empty() {
        return Err(StorageError::Message("路径不能为空".into()));
    }
    if text.contains('\0') {
        return Err(StorageError::Message("路径不能包含空字符".into()));
    }
    if text == "~" {
        return dirs::home_dir()
            .ok_or_else(|| StorageError::Message("无法解析用户主目录（~）".into()));
    }
    if let Some(rest) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\")) {
        let home = dirs::home_dir()
            .ok_or_else(|| StorageError::Message("无法解析用户主目录（~）".into()))?;
        return Ok(home.join(rest));
    }
    Ok(PathBuf::from(text))
}

/// 校验私钥基准文件名，拒绝路径穿越、分隔符、控制字符、尾随 `.pub` 及 Windows 保留设备名。
///
/// @author kongweiguang
pub fn validate_key_filename(raw: &str) -> Result<String, StorageError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(StorageError::Message("文件名不能为空".into()));
    }
    if name.len() > 128 {
        return Err(StorageError::Message(
            "文件名长度不能超过 128 个字符".into(),
        ));
    }
    if name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.ends_with('.')
        || name.ends_with(' ')
        || name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(StorageError::Message(
            "文件名包含非法字符，请仅输入纯文件名（不含路径分隔符）".into(),
        ));
    }
    if name.to_ascii_lowercase().ends_with(".pub") {
        return Err(StorageError::Message(
            "请填写私钥基础文件名（无需带 .pub 后缀，公钥会自动加 .pub）".into(),
        ));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    if matches!(
        stem.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    ) {
        return Err(StorageError::Message("文件名不能使用系统保留设备名".into()));
    }
    Ok(name.to_owned())
}

/// 同时保存私钥与 `.pub` 公钥，保证权限收紧与防覆盖前置检查一致。
///
/// 若为新建场景且公钥写入失败，自动回滚删除刚创建的私钥文件，避免残留孤儿私钥。
///
/// @author kongweiguang
pub fn write_key_pair(
    directory: &Path,
    file_name: &str,
    private_pem: &str,
    public_openssh: &str,
    allow_overwrite: bool,
) -> Result<SavedKeyPaths, StorageError> {
    let base_name = validate_key_filename(file_name)?;
    let dir = ensure_safe_directory(directory)?;
    let private_path = dir.join(&base_name);
    let public_path = dir.join(format!("{base_name}.pub"));

    let private_existed = check_target_writable(&private_path, allow_overwrite)?;
    let _public_existed = check_target_writable(&public_path, allow_overwrite)?;

    write_file_atomically(&private_path, private_pem.as_bytes(), true)?;
    let mut public_line = public_openssh.trim_end_matches(['\r', '\n']).to_owned();
    public_line.push('\n');
    if let Err(err) = write_file_atomically(&public_path, public_line.as_bytes(), false) {
        if !private_existed {
            let _ = fs::remove_file(&private_path);
        }
        return Err(err);
    }

    Ok(SavedKeyPaths {
        private_path: Some(private_path),
        public_path: Some(public_path),
    })
}

/// 仅保存 `.pub` 公钥文件，便于生成后或从已有私钥派生后单独导出公钥。
///
/// @author kongweiguang
pub fn write_public_key_only(
    directory: &Path,
    file_name: &str,
    public_openssh: &str,
    allow_overwrite: bool,
) -> Result<SavedKeyPaths, StorageError> {
    let base_name = validate_key_filename(file_name)?;
    let dir = ensure_safe_directory(directory)?;
    let public_path = dir.join(format!("{base_name}.pub"));
    let _ = check_target_writable(&public_path, allow_overwrite)?;

    let mut public_line = public_openssh.trim_end_matches(['\r', '\n']).to_owned();
    public_line.push('\n');
    write_file_atomically(&public_path, public_line.as_bytes(), false)?;

    Ok(SavedKeyPaths {
        private_path: None,
        public_path: Some(public_path),
    })
}

/// 有界读取本地私钥文件并包裹在 `Zeroizing<Vec<u8>>` 中，拒绝目录与超大文件。
///
/// @author kongweiguang
pub fn read_private_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    if path.as_os_str().is_empty() {
        return Err(StorageError::Message("请先选择私钥文件".into()));
    }
    let metadata = fs::metadata(path).map_err(|err| StorageError::io("无法访问私钥文件", err))?;
    if !metadata.is_file() {
        return Err(StorageError::Message("所选路径不是普通文件".into()));
    }
    if metadata.len() > MAX_PRIVATE_KEY_FILE_BYTES as u64 {
        return Err(StorageError::Message(
            "文件体积超过 256 KiB，不像是有效的 SSH 私钥".into(),
        ));
    }
    let bytes = fs::read(path).map_err(|err| StorageError::io("读取私钥文件失败", err))?;
    Ok(Zeroizing::new(bytes))
}

/// 有界读取本地 `.pub` 公钥文件（上限 64 KiB），拒绝目录与超大文件。
///
/// @author kongweiguang
pub fn read_public_key_file(path: &Path) -> Result<Vec<u8>, StorageError> {
    if path.as_os_str().is_empty() {
        return Err(StorageError::Message("请先选择公钥文件".into()));
    }
    let metadata = fs::metadata(path).map_err(|err| StorageError::io("无法访问公钥文件", err))?;
    if !metadata.is_file() {
        return Err(StorageError::Message("所选路径不是普通文件".into()));
    }
    if metadata.len() > MAX_PUBLIC_KEY_FILE_BYTES as u64 {
        return Err(StorageError::Message(
            "文件体积超过 64 KiB，不像是有效的 SSH 公钥".into(),
        ));
    }
    fs::read(path).map_err(|err| StorageError::io("读取公钥文件失败", err))
}

/// 给定用户选中的单个路径后推导出的配套私钥/公钥路径对。
///
/// @author kongweiguang
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedKeyPaths {
    pub private_path: Option<PathBuf>,
    pub public_path: Option<PathBuf>,
    pub selected_is_public: bool,
}

/// 根据用户选择的任意密钥路径（私钥或 `.pub` 公钥）解析其同目录配套文件，均拒绝符号链接。
///
/// 当用户选择 `id_ed25519` 时自动探测同目录 `id_ed25519.pub`；当用户选择 `id_ed25519.pub` 时
/// 自动探测同目录 `id_ed25519`，支撑免口令直接看公钥与按需解密私钥的顺滑衔接。
///
/// @author kongweiguang
pub fn resolve_key_pair_paths(selected: &Path) -> ResolvedKeyPaths {
    let file_name = selected
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let is_pub =
        file_name.len() > 4 && file_name[file_name.len() - 4..].eq_ignore_ascii_case(".pub");
    if is_pub {
        let base_name = &file_name[..file_name.len() - 4];
        let private_path = selected
            .parent()
            .map(|dir| dir.join(base_name))
            .filter(|candidate| is_regular_non_symlink(candidate));
        let public_path = is_regular_non_symlink(selected).then(|| selected.to_path_buf());
        ResolvedKeyPaths {
            private_path,
            public_path,
            selected_is_public: true,
        }
    } else {
        let private_path = is_regular_non_symlink(selected).then(|| selected.to_path_buf());
        let public_path = selected
            .parent()
            .filter(|_| !file_name.is_empty())
            .map(|dir| dir.join(format!("{file_name}.pub")))
            .filter(|candidate| is_regular_non_symlink(candidate));
        ResolvedKeyPaths {
            private_path,
            public_path,
            selected_is_public: false,
        }
    }
}

/// `~/.ssh` 目录扫描出的逻辑密钥条目，将同名私钥与 `.pub` 公钥聚合成单项，避免下拉框重复列举。
///
/// @author kongweiguang
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSshKeyEntry {
    pub name: String,
    pub private_path: Option<PathBuf>,
    pub public_path: Option<PathBuf>,
    pub algorithm_badge: Option<String>,
    pub encrypted: Option<bool>,
}

impl LocalSshKeyEntry {
    /// 返回下拉选项绑定的主文件路径：优先私钥路径，仅有公钥时返回 `.pub` 路径。
    ///
    /// @author kongweiguang
    pub fn primary_path(&self) -> Option<&Path> {
        self.private_path.as_deref().or(self.public_path.as_deref())
    }

    /// 生成面向用户与多关键词搜索的可读展示标签，例如 `id_ed25519 · Ed25519 · 有公钥` 或 `id_rsa · 仅私钥`。
    ///
    /// @author kongweiguang
    pub fn display_label(&self) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(3);
        parts.push(&self.name);
        if let Some(alg) = self.algorithm_badge.as_deref().filter(|s| !s.is_empty()) {
            parts.push(alg);
        }
        let status = match (&self.private_path, &self.public_path) {
            (Some(_), Some(_)) => "有公钥",
            (Some(_), None) => "仅私钥",
            (None, Some(_)) => "仅公钥",
            (None, None) => "",
        };
        if !status.is_empty() {
            parts.push(status);
        }
        parts.join(" · ")
    }
}

/// 安全只读扫描指定 SSH 目录（仅一层常规文件），聚合私钥与 `.pub` 公钥为逻辑密钥列表。
///
/// 约束与安全取舍：
/// - 拒绝符号链接目录及任何符号链接文件，避免路径逃逸；
/// - 跳过 `known_hosts*`、`config*`、`authorized_keys*`、隐藏/临时文件、证书与超大文件；
/// - 仅识别通过头校验的私钥和通过 OpenSSH 解析的 `.pub` 公钥，私钥字节以 `Zeroizing` 瞬时探测后立即释放。
///
/// @author kongweiguang
pub fn scan_ssh_keys_in_dir(dir: &Path) -> Vec<LocalSshKeyEntry> {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Vec::new();
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };

    let mut aggregated: BTreeMap<String, LocalSshKeyEntry> = BTreeMap::new();
    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let file_name_os = entry.file_name();
        let Some(file_name) = file_name_os.to_str() else {
            continue;
        };
        if should_skip_ssh_dir_filename(file_name) {
            continue;
        }
        let path = entry.path();
        if !is_regular_non_symlink(&path) {
            continue;
        }
        let Some(path_str) = path.to_str() else {
            continue;
        };
        if path_str.len() > MAX_SELECT_OPTION_VALUE_BYTES {
            continue;
        }

        let is_pub =
            file_name.len() > 4 && file_name[file_name.len() - 4..].eq_ignore_ascii_case(".pub");
        if is_pub {
            let base_name = &file_name[..file_name.len() - 4];
            if base_name.is_empty() || should_skip_ssh_dir_filename(base_name) {
                continue;
            }
            let Ok(bytes) = read_public_key_file(&path) else {
                continue;
            };
            let Ok(summary) = inspect_public_key(&bytes) else {
                continue;
            };
            let item = aggregated
                .entry(base_name.to_owned())
                .or_insert_with(|| LocalSshKeyEntry {
                    name: base_name.to_owned(),
                    private_path: None,
                    public_path: None,
                    algorithm_badge: None,
                    encrypted: None,
                });
            item.public_path = Some(path);
            item.algorithm_badge = Some(summary.algorithm_badge);
        } else {
            let Ok(bytes) = read_private_key_file(&path) else {
                continue;
            };
            let Some(probe) = probe_private_key_header(&bytes) else {
                continue;
            };
            let item = aggregated
                .entry(file_name.to_owned())
                .or_insert_with(|| LocalSshKeyEntry {
                    name: file_name.to_owned(),
                    private_path: None,
                    public_path: None,
                    algorithm_badge: None,
                    encrypted: None,
                });
            item.private_path = Some(path);
            item.encrypted = probe.encrypted;
            if item.algorithm_badge.is_none() {
                item.algorithm_badge = probe.algorithm_badge;
            }
        }
    }

    let mut entries: Vec<LocalSshKeyEntry> = aggregated.into_values().collect();
    entries.sort_by(|a, b| {
        default_key_sort_rank(&a.name)
            .cmp(&default_key_sort_rank(&b.name))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    entries.truncate(MAX_SCANNED_LOCAL_KEYS);
    entries
}

/// 扫描当前用户默认的 `~/.ssh` 目录，目录不存在或不可读时返回空列表，不阻断面板打开。
///
/// @author kongweiguang
pub fn scan_default_ssh_keys() -> Vec<LocalSshKeyEntry> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    scan_ssh_keys_in_dir(&home.join(".ssh"))
}

/// 将本地密钥扫描条目投影为原生视图 `select_options` 所需的 `{label, value}` 列表。
///
/// @author kongweiguang
pub fn local_key_options_from_entries(entries: &[LocalSshKeyEntry]) -> Vec<Value> {
    entries
        .iter()
        .filter_map(|entry| {
            let path = entry.primary_path()?.to_str()?;
            if path.is_empty() || path.len() > MAX_SELECT_OPTION_VALUE_BYTES {
                return None;
            }
            Some(json!({
                "label": entry.display_label(),
                "value": path,
            }))
        })
        .collect()
}

/// 判断目录项是否为非符号链接的普通文件，双重防止目录遍历期间符号链接替换。
///
/// @author kongweiguang
fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.is_file())
        .unwrap_or(false)
}

/// 过滤 `~/.ssh` 中明确不属于用户密钥对的配置、主机指纹、授权列表、证书与临时文件。
///
/// @author kongweiguang
fn should_skip_ssh_dir_filename(file_name: &str) -> bool {
    if file_name.is_empty() || file_name.starts_with('.') {
        return true;
    }
    let lower = file_name.to_ascii_lowercase();
    if lower.starts_with("known_hosts")
        || lower.starts_with("config")
        || lower.starts_with("authorized_keys")
        || lower.ends_with("-cert.pub")
    {
        return true;
    }
    lower.ends_with(".tmp")
        || lower.ends_with(".bak")
        || lower.ends_with(".old")
        || lower.ends_with(".orig")
        || lower.ends_with(".swp")
        || lower.ends_with(".swo")
        || lower.ends_with('~')
        || lower.ends_with(".lock")
        || lower.ends_with(".log")
        || lower.ends_with(".ppk")
}

/// 为常见 OpenSSH 默认密钥名提供靠前排序权重，让 `id_ed25519` 等主密钥优先呈现在下拉顶部。
///
/// @author kongweiguang
fn default_key_sort_rank(name: &str) -> u8 {
    match name {
        "id_ed25519" => 0,
        "id_ecdsa" => 1,
        "id_rsa" => 2,
        _ => 3,
    }
}

/// 校验或创建目标目录；拒绝符号链接目录，并在 Unix 上为新建目录设置 `0700` 权限。
///
/// @author kongweiguang
fn ensure_safe_directory(directory: &Path) -> Result<PathBuf, StorageError> {
    if directory.as_os_str().is_empty() {
        return Err(StorageError::Message("请先选择或填写保存目录".into()));
    }
    match fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(StorageError::Message(
                    "拒绝写入符号链接目录，请选择真实目录".into(),
                ));
            }
            if !metadata.is_dir() {
                return Err(StorageError::Message("保存路径不是目录".into()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(directory).map_err(|e| StorageError::io("创建保存目录失败", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                    .map_err(|e| StorageError::io("设置目录权限失败", e))?;
            }
        }
        Err(err) => return Err(StorageError::io("检查保存目录失败", err)),
    }
    Ok(directory.to_path_buf())
}

/// 落盘前检查目标路径：拒绝符号链接与目录，未显式允许覆盖时返回 `AlreadyExists`；返回值表示原文件是否存在。
///
/// @author kongweiguang
fn check_target_writable(path: &Path, allow_overwrite: bool) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(StorageError::Message(format!(
                    "目标路径是符号链接，拒绝写入：{}",
                    path.display()
                )));
            }
            if metadata.is_dir() {
                return Err(StorageError::Message(format!(
                    "目标路径是目录，无法覆盖：{}",
                    path.display()
                )));
            }
            if !allow_overwrite {
                return Err(StorageError::AlreadyExists(path.to_path_buf()));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(StorageError::io("检查目标文件失败", err)),
    }
}

/// 在同目录创建受控临时文件，完成写入、刷盘与权限收紧后再原子替换目标文件。
///
/// 任何中途失败均立即尝试删除临时文件，防止残留损坏的密钥片段。
///
/// @author kongweiguang
fn write_file_atomically(
    target: &Path,
    bytes: &[u8],
    restrict_private: bool,
) -> Result<(), StorageError> {
    let parent = target
        .parent()
        .ok_or_else(|| StorageError::Message("无法解析目标文件的父目录".into()))?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let temp_path = parent.join(format!(".kerminal-keygen-{pid}-{seq}.tmp"));

    let write_result = (|| -> Result<(), StorageError> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if restrict_private { 0o600 } else { 0o644 });
        }
        let mut file = options
            .open(&temp_path)
            .map_err(|e| StorageError::io("创建临时文件失败", e))?;
        file.write_all(bytes)
            .map_err(|e| StorageError::io("写入密钥内容失败", e))?;
        file.sync_all()
            .map_err(|e| StorageError::io("同步密钥文件到磁盘失败", e))?;
        drop(file);

        if restrict_private {
            apply_private_key_permissions(&temp_path)?;
        }

        replace_file(&temp_path, target)?;

        if restrict_private {
            // 替换后再次确认受保护 DACL，避免目标目录继承覆写权限。
            apply_private_key_permissions(target)?;
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

/// 单步原子替换目标文件：Unix 使用 `rename`，Windows 使用 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 避免先删后移的丢失窗口。
///
/// @author kongweiguang
fn replace_file(temp_path: &Path, target: &Path) -> Result<(), StorageError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };

        let src: Vec<u16> = temp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(StorageError::io(
                "原子提交密钥文件失败",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(temp_path, target).map_err(|err| StorageError::io("提交密钥文件失败", err))
    }
}

/// 对私钥文件收紧访问权限：Unix 强制 `0600`，Windows 设置仅当前用户 SID 可读写的受保护 DACL。
///
/// @author kongweiguang
fn apply_private_key_permissions(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| StorageError::io("收紧私钥文件权限失败", e))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        restrict_windows_private_key_acl(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Windows 下使用当前进程用户 SID 构造受保护 DACL（移除继承权限），与 OpenSSH for Windows 要求一致。
///
/// @author kongweiguang
#[cfg(windows)]
fn restrict_windows_private_key_acl(path: &Path) -> Result<(), StorageError> {
    use std::{os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree},
        Security::{
            ACL,
            Authorization::{
                EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
                SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
                TRUSTEE_W,
            },
            DACL_SECURITY_INFORMATION, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct TokenHandle(HANDLE);
    impl Drop for TokenHandle {
        /// 关闭当前进程令牌句柄，避免内核句柄泄漏。
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    struct AclHandle(*mut ACL);
    impl Drop for AclHandle {
        /// 释放 `SetEntriesInAclW` 分配的本地堆内存。
        fn drop(&mut self) {
            unsafe { LocalFree(self.0.cast()) };
        }
    }

    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(StorageError::io(
            "打开当前用户令牌失败",
            std::io::Error::last_os_error(),
        ));
    }
    let _token = TokenHandle(token);

    let mut required = 0_u32;
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut required);
    }
    if required == 0 {
        return Err(StorageError::io(
            "查询当前用户 SID 长度失败",
            std::io::Error::last_os_error(),
        ));
    }
    let mut storage = vec![0_u64; (required as usize).div_ceil(size_of::<u64>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(StorageError::io(
            "读取当前用户 SID 失败",
            std::io::Error::last_os_error(),
        ));
    }

    let token_user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0x001F_01FF,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: token_user.User.Sid.cast(),
        },
    };
    let mut acl = ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(1, &entry, ptr::null(), &mut acl) };
    if status != ERROR_SUCCESS {
        return Err(StorageError::io(
            "构造私钥 ACL 失败",
            std::io::Error::from_raw_os_error(status as i32),
        ));
    }
    let _acl = AclHandle(acl);

    let canonical =
        fs::canonicalize(path).map_err(|e| StorageError::io("解析私钥规范路径失败", e))?;
    let wide: Vec<u16> = canonical.as_os_str().encode_wide().chain(Some(0)).collect();
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(StorageError::io(
            "应用私钥独占访问权限失败",
            std::io::Error::from_raw_os_error(status as i32),
        ));
    }
    Ok(())
}
