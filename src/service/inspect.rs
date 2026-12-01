//! Tab 2「本地已有密钥」动作处理器：扫描 `~/.ssh`、免口令预览 `.pub`、部署公钥至 SSH 主机、解密私钥与改密另存。
//!
//! @author kongweiguang

use std::path::{Path, PathBuf};

use kerminal_plugin_sdk::{Context, Error, Result};
use serde_json::{Value, json};
use ssh_key::PrivateKey;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    keygen::{
        KeyMaterial, KeygenError, PublicKeySummary, inspect_private_key, inspect_public_key,
        reencrypt_private_key,
    },
    storage::{
        default_ssh_dir, normalize_user_path, read_private_key_file, read_public_key_file,
        resolve_key_pair_paths, write_key_pair, write_public_key_only,
    },
};

use super::{
    CANCELLED_CODE, InspectedSession, KeygenService, STALE_INSTANCE_CODE, business_error,
    deploy_public_key_to_host, fetch_ssh_host_options, field_bool, field_str, notify_host,
    scan_local_key_options,
};

/// 内部口令缺失哨兵，供阻塞线程回传给异步层自动展开口令输入区。
const PASSPHRASE_REQUIRED_SENTINEL: &str = "__PASSPHRASE_REQUIRED__";

/// Tab 2 加载本地密钥的三种结构化结果：只读 `.pub` 预览、完整解密私钥或待输入口令。
///
/// @author kongweiguang
enum InspectOutcome {
    PublicPreview {
        summary: PublicKeySummary,
        private_path: Option<PathBuf>,
        public_path: PathBuf,
    },
    DecryptedPrivate {
        decrypted: Box<PrivateKey>,
        material: KeyMaterial,
        private_path: PathBuf,
    },
    NeedsPassphrase {
        private_path: PathBuf,
    },
}

impl KeygenService {
    /// 重新扫描 `~/.ssh` 目录更新本地密钥下拉列表；若当前选中项已从磁盘消失则清空选中值避免过期提示。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_refresh_local(
        &self,
        data: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let options = scan_local_key_options(cancel).await?;
        let no_local_keys = options.is_empty();
        let current = field_str(data, "inspectLocalKey").trim();
        let still_exists = !current.is_empty()
            && options
                .iter()
                .any(|item| item.get("value").and_then(Value::as_str) == Some(current));

        let mut patch = serde_json::Map::new();
        patch.insert("inspectKeyOptions".into(), Value::Array(options));
        patch.insert("noLocalKeys".into(), Value::Bool(no_local_keys));
        if !current.is_empty() && !still_exists {
            patch.insert("inspectLocalKey".into(), Value::String(String::new()));
        }
        patch.insert("inspectError".into(), Value::String(String::new()));
        patch.insert("hasInspectError".into(), Value::Bool(false));
        patch.insert("actionError".into(), Value::String(String::new()));
        patch.insert("hasError".into(), Value::Bool(false));
        Ok(json!({ "patch": Value::Object(patch) }))
    }

    /// 响应 `~/.ssh` 下拉选中事件：有 `.pub` 时免口令立即解析公钥并开放复制/部署；仅私钥时无口令则直出，加密则自动展开口令框。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_select_local(
        &self,
        instance: &str,
        data: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let selected = field_str(data, "inspectLocalKey").trim().to_owned();
        if selected.is_empty() {
            return Ok(json!({ "patch": {} }));
        }

        let join =
            tokio::task::spawn_blocking(move || -> std::result::Result<InspectOutcome, String> {
                let resolved =
                    normalize_user_path(&selected).map_err(|err| err.message_for_export())?;
                let paths = resolve_key_pair_paths(&resolved);

                if let Some(pub_path) = paths.public_path.clone()
                    && let Ok(bytes) = read_public_key_file(&pub_path)
                    && let Ok(summary) = inspect_public_key(&bytes)
                {
                    return Ok(InspectOutcome::PublicPreview {
                        summary,
                        private_path: paths.private_path,
                        public_path: pub_path,
                    });
                }

                if let Some(priv_path) = paths.private_path {
                    let bytes = read_private_key_file(&priv_path)
                        .map_err(|err| err.message_for_export())?;
                    return match inspect_private_key(&bytes, None) {
                        Ok((decrypted, material)) => Ok(InspectOutcome::DecryptedPrivate {
                            decrypted: Box::new(decrypted),
                            material,
                            private_path: priv_path,
                        }),
                        Err(KeygenError::PassphraseRequired) => {
                            Ok(InspectOutcome::NeedsPassphrase {
                                private_path: priv_path,
                            })
                        }
                        Err(other) => Err(other.message().to_owned()),
                    };
                }

                Err("所选路径未找到可读的本地私钥或 .pub 公钥文件".into())
            });

        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::new(CANCELLED_CODE, "cancelled")),
            joined = join => match joined {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(message)) => return Err(business_error(message)),
                Err(_) => return Err(business_error("读取本地密钥任务意外中止")),
            }
        };

        self.apply_inspect_outcome(instance, outcome).await
    }

    /// 读取并解析本地密钥：支持直接读取手动选择的 `.pub` 公钥（免口令），以及解密 OpenSSH 私钥并预填改密默认项。
    ///
    /// 若检测到私钥已加密而用户尚未开启口令保护开关，自动推送 `view.update` 展开口令输入区，减少一次手动切换。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_load(
        &self,
        cx: &Context,
        instance: &str,
        data: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let path_raw = field_str(data, "inspectPath").trim().to_owned();
        if path_raw.is_empty() {
            return Err(business_error("请先从 ~/.ssh 选择密钥或填写本地密钥路径"));
        }
        let use_passphrase = field_bool(data, "inspectUsePassphrase");
        let passphrase =
            use_passphrase.then(|| Zeroizing::new(field_str(data, "inspectPassphrase").to_owned()));

        let join =
            tokio::task::spawn_blocking(move || -> std::result::Result<InspectOutcome, String> {
                let resolved =
                    normalize_user_path(&path_raw).map_err(|err| err.message_for_export())?;
                let paths = resolve_key_pair_paths(&resolved);

                // 用户手动选择 .pub 文件且未开启解密口令时，免口令直接解析公钥并关联同目录私钥（若存在）。
                if paths.selected_is_public && !(use_passphrase && paths.private_path.is_some()) {
                    let bytes =
                        read_public_key_file(&resolved).map_err(|err| err.message_for_export())?;
                    let summary =
                        inspect_public_key(&bytes).map_err(|err| err.message().to_owned())?;
                    return Ok(InspectOutcome::PublicPreview {
                        summary,
                        private_path: paths.private_path,
                        public_path: resolved,
                    });
                }

                let target_private = if paths.selected_is_public {
                    paths.private_path.ok_or_else(|| {
                        "该 .pub 文件同目录下未找到配套私钥，仅支持预览、复制与部署公钥".to_owned()
                    })?
                } else {
                    resolved
                };

                let bytes = read_private_key_file(&target_private)
                    .map_err(|err| err.message_for_export())?;
                let (decrypted, material) =
                    inspect_private_key(&bytes, passphrase.as_deref().map(String::as_str))
                        .map_err(|err| match err {
                            KeygenError::PassphraseRequired => {
                                PASSPHRASE_REQUIRED_SENTINEL.to_owned()
                            }
                            other => other.message().to_owned(),
                        })?;
                Ok(InspectOutcome::DecryptedPrivate {
                    decrypted: Box::new(decrypted),
                    material,
                    private_path: target_private,
                })
            });

        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::new(CANCELLED_CODE, "cancelled")),
            joined = join => match joined {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(message)) if message == PASSPHRASE_REQUIRED_SENTINEL => {
                    if !use_passphrase {
                        let _ = cx
                            .request(
                                "view.update",
                                json!({
                                    "instance": instance,
                                    "patch": { "inspectUsePassphrase": true }
                                }),
                                CancellationToken::new(),
                            )
                            .await;
                    }
                    return Err(business_error(KeygenError::PassphraseRequired.message()));
                }
                Ok(Err(message)) => return Err(business_error(message)),
                Err(_) => return Err(business_error("读取私钥任务意外中止")),
            }
        };

        self.apply_inspect_outcome(instance, outcome).await
    }

    /// 将解析结果写入当前实例的 `InspectedSession` 并组装一致的视图状态补丁。
    ///
    /// @author kongweiguang
    async fn apply_inspect_outcome(
        &self,
        instance: &str,
        outcome: InspectOutcome,
    ) -> Result<Value> {
        match outcome {
            InspectOutcome::PublicPreview {
                summary,
                private_path,
                public_path,
            } => {
                let display_path = private_path
                    .as_ref()
                    .unwrap_or(&public_path)
                    .to_string_lossy()
                    .into_owned();
                let has_private_file = private_path.is_some();
                let has_comment = !summary.comment.is_empty();
                let patch = json!({
                    "inspectPath": display_path,
                    "inspectHasKey": true,
                    "inspectHasPrivateKey": false,
                    "inspectHasPrivateFile": has_private_file,
                    "inspectNeedsDecryptNotice": has_private_file,
                    "inspectAlgorithmBadge": summary.algorithm_badge,
                    "inspectEncrypted": false,
                    "inspectUnencrypted": false,
                    "inspectPublicOnly": true,
                    "inspectFingerprint": summary.fingerprint_sha256,
                    "inspectSpec": summary.spec_label,
                    "inspectComment": summary.comment,
                    "inspectHasComment": has_comment,
                    "inspectPublicKey": summary.public_key_openssh,
                    "inspectUsePassphrase": false,
                    "inspectPassphrase": "",
                    "showReencrypt": false,
                    "inspectHint": "",
                    "inspectNotice": "",
                    "inspectDeployNotice": "",
                    "inspectError": "",
                    "hasInspectError": false,
                    "actionError": "",
                    "hasError": false
                });

                let mut map = self.instances.lock().await;
                let Some(session) = map.get_mut(instance) else {
                    return Err(Error::new(STALE_INSTANCE_CODE, "视图实例不存在或已关闭"));
                };
                session.inspected = Some(InspectedSession {
                    decrypted_key: None,
                    public_key_openssh: summary.public_key_openssh,
                    private_path: private_path.map(|p| p.to_string_lossy().into_owned()),
                });
                Ok(json!({ "patch": patch }))
            }
            InspectOutcome::DecryptedPrivate {
                decrypted,
                material,
                private_path,
            } => {
                let (default_dir, suggested_name) = suggested_reencrypt_target(&private_path);
                let has_comment = !material.comment.is_empty();
                let patch = json!({
                    "inspectPath": private_path.to_string_lossy(),
                    "inspectHasKey": true,
                    "inspectHasPrivateKey": true,
                    "inspectHasPrivateFile": true,
                    "inspectNeedsDecryptNotice": false,
                    "inspectAlgorithmBadge": material.algorithm_badge,
                    "inspectEncrypted": material.encrypted,
                    "inspectUnencrypted": !material.encrypted,
                    "inspectPublicOnly": false,
                    "inspectFingerprint": material.fingerprint_sha256,
                    "inspectSpec": material.spec_label,
                    "inspectComment": material.comment,
                    "inspectHasComment": has_comment,
                    "inspectPublicKey": material.public_key_openssh,
                    "inspectPassphrase": "",
                    "inspectHint": "",
                    "inspectNotice": "",
                    "inspectDeployNotice": "",
                    "inspectError": "",
                    "hasInspectError": false,
                    "actionError": "",
                    "hasError": false,
                    "reencryptComment": material.comment,
                    "reencryptDir": default_dir,
                    "reencryptFileName": suggested_name
                });

                let mut map = self.instances.lock().await;
                let Some(session) = map.get_mut(instance) else {
                    return Err(Error::new(STALE_INSTANCE_CODE, "视图实例不存在或已关闭"));
                };
                session.inspected = Some(InspectedSession {
                    decrypted_key: Some(*decrypted),
                    public_key_openssh: material.public_key_openssh,
                    private_path: Some(private_path.to_string_lossy().into_owned()),
                });
                Ok(json!({ "patch": patch }))
            }
            InspectOutcome::NeedsPassphrase { private_path } => {
                let mut map = self.instances.lock().await;
                let Some(session) = map.get_mut(instance) else {
                    return Err(Error::new(STALE_INSTANCE_CODE, "视图实例不存在或已关闭"));
                };
                session.inspected = None;
                Ok(json!({
                    "patch": {
                        "inspectPath": private_path.to_string_lossy(),
                        "inspectHasKey": false,
                        "inspectHasPrivateKey": false,
                        "inspectHasPrivateFile": false,
                        "inspectNeedsDecryptNotice": false,
                        "inspectAlgorithmBadge": "",
                        "inspectEncrypted": false,
                        "inspectUnencrypted": false,
                        "inspectPublicOnly": false,
                        "inspectFingerprint": "",
                        "inspectSpec": "",
                        "inspectComment": "",
                        "inspectHasComment": false,
                        "inspectPublicKey": "",
                        "inspectUsePassphrase": true,
                        "inspectPassphrase": "",
                        "showReencrypt": false,
                        "inspectHint": "该私钥受口令保护且缺少配套 .pub 文件，请输入解密口令后点击「解密并加载私钥」。",
                        "inspectNotice": "",
                        "inspectDeployNotice": "",
                        "inspectError": "",
                        "hasInspectError": false,
                        "actionError": "",
                        "hasError": false
                    }
                }))
            }
        }
    }

    /// 清空 Tab 2 已加载密钥状态并擦除内存中的解密私钥对象。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_clear(&self, instance: &str) -> Result<Value> {
        let mut map = self.instances.lock().await;
        let Some(session) = map.get_mut(instance) else {
            return Err(Error::new(STALE_INSTANCE_CODE, "视图实例不存在或已关闭"));
        };
        session.inspected = None;
        Ok(json!({
            "patch": {
                "inspectLocalKey": "",
                "inspectPath": "",
                "inspectUsePassphrase": false,
                "inspectPassphrase": "",
                "inspectHasKey": false,
                "inspectHasPrivateKey": false,
                "inspectHasPrivateFile": false,
                "inspectNeedsDecryptNotice": false,
                "inspectAlgorithmBadge": "",
                "inspectEncrypted": false,
                "inspectUnencrypted": false,
                "inspectPublicOnly": false,
                "inspectFingerprint": "",
                "inspectSpec": "",
                "inspectComment": "",
                "inspectHasComment": false,
                "inspectPublicKey": "",
                "inspectHint": "",
                "inspectNotice": "",
                "inspectDeployNotice": "",
                "showReencrypt": false,
                "inspectError": "",
                "hasInspectError": false,
                "actionError": "",
                "hasError": false
            }
        }))
    }

    /// 复制当前已预览或已派生的 OpenSSH 公钥到剪贴板。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_copy_public(
        &self,
        cx: &Context,
        instance: &str,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let public_key = {
            let map = self.instances.lock().await;
            map.get(instance)
                .and_then(|s| s.inspected.as_ref())
                .map(|i| i.public_key_openssh.clone())
        }
        .ok_or_else(|| business_error("请先选择或读取本地密钥"))?;

        cx.request("clipboard.write", json!({ "text": public_key }), cancel)
            .await
            .map_err(|_| business_error("写入剪贴板失败"))?;

        Ok(json!({
            "patch": {
                "inspectNotice": "已复制公钥到剪贴板",
                "inspectError": "",
                "hasInspectError": false,
                "actionError": "",
                "hasError": false
            }
        }))
    }

    /// 刷新 Tab 2 部署区使用的已保存 SSH 主机下拉列表；失败错误就地展示在 Tab 2。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_refresh_hosts(
        &self,
        cx: &Context,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let hosts = fetch_ssh_host_options(cx, cancel)
            .await
            .map_err(|_| business_error("无法读取已保存的主机列表"))?;
        let no_hosts = hosts.is_empty();
        Ok(json!({
            "patch": {
                "sshHostOptions": hosts,
                "noSshHosts": no_hosts,
                "inspectError": "",
                "hasInspectError": false,
                "actionError": "",
                "hasError": false
            }
        }))
    }

    /// 将当前 Tab 2 选中的本地已有公钥（无论是 `.pub` 预览还是私钥派生）幂等部署到目标 SSH 主机。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_deploy_host(
        &self,
        cx: &Context,
        instance: &str,
        data: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let host_id = field_str(data, "inspectDeployHostId").trim().to_owned();
        if host_id.is_empty() {
            return Err(business_error("请先选择目标 SSH 主机"));
        }
        let public_key = {
            let map = self.instances.lock().await;
            map.get(instance)
                .and_then(|s| s.inspected.as_ref())
                .map(|i| i.public_key_openssh.clone())
        }
        .ok_or_else(|| business_error("请先选择或读取本地密钥后再部署"))?;

        let notice = deploy_public_key_to_host(cx, &host_id, &public_key, cancel).await?;
        Ok(json!({
            "patch": {
                "inspectDeployNotice": notice,
                "inspectError": "",
                "hasInspectError": false,
                "actionError": "",
                "hasError": false
            }
        }))
    }

    /// 将派生公钥导出为原私钥同目录下的 `<原文件名>.pub`（不覆盖已有文件），并同步刷新 `~/.ssh` 列表。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_export_public(
        &self,
        cx: &Context,
        instance: &str,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let (private_path, public_key) = {
            let map = self.instances.lock().await;
            map.get(instance)
                .and_then(|s| s.inspected.as_ref())
                .and_then(|i| {
                    i.private_path
                        .as_ref()
                        .map(|path| (path.clone(), i.public_key_openssh.clone()))
                })
        }
        .ok_or_else(|| business_error("请先解密并加载本地私钥后再导出 .pub 公钥"))?;

        let join = tokio::task::spawn_blocking(move || {
            let src = PathBuf::from(&private_path);
            let dir = src
                .parent()
                .ok_or_else(|| "无法解析原私钥所在目录".to_owned())?;
            let file_name = src
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| "无法解析原私钥文件名".to_owned())?;
            write_public_key_only(dir, file_name, &public_key, false)
                .map_err(|err| err.message_for_export())
        });
        let saved = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::new(CANCELLED_CODE, "cancelled")),
            joined = join => match joined {
                Ok(Ok(paths)) => paths,
                Ok(Err(message)) => return Err(business_error(message)),
                Err(_) => return Err(business_error("导出公钥任务意外中止")),
            }
        };

        let notice = saved
            .public_path
            .as_ref()
            .map(|p| format!("已导出公钥：{}", p.display()))
            .unwrap_or_else(|| "已导出公钥".into());
        notify_host(cx, "success", &notice).await;
        let local_keys = scan_local_key_options(CancellationToken::new())
            .await
            .unwrap_or_default();
        let no_local_keys = local_keys.is_empty();

        Ok(json!({
            "patch": {
                "inspectNotice": notice,
                "inspectKeyOptions": local_keys,
                "noLocalKeys": no_local_keys,
                "inspectError": "",
                "hasInspectError": false,
                "actionError": "",
                "hasError": false
            }
        }))
    }

    /// 修改已解密本机私钥的保护口令（或移除口令）与注释，并安全另存为新的密钥对。
    ///
    /// @author kongweiguang
    pub(super) async fn action_inspect_save_reencrypted(
        &self,
        cx: &Context,
        instance: &str,
        data: &Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let decrypted = {
            let map = self.instances.lock().await;
            map.get(instance)
                .and_then(|s| s.inspected.as_ref())
                .and_then(|i| i.decrypted_key.clone())
        }
        .ok_or_else(|| {
            business_error("当前尚未解密本地私钥，请先点击「解密并加载私钥」后再修改口令或注释")
        })?;

        let new_comment = field_str(data, "reencryptComment").to_owned();
        let use_new_pass = field_bool(data, "reencryptUsePassphrase");
        let new_pass =
            use_new_pass.then(|| Zeroizing::new(field_str(data, "reencryptPassphrase").to_owned()));
        let dir_raw = field_str(data, "reencryptDir").trim().to_owned();
        let file_name = field_str(data, "reencryptFileName").trim().to_owned();
        let allow_overwrite = field_bool(data, "reencryptOverwrite");

        let join = tokio::task::spawn_blocking(move || {
            let dir =
                normalize_user_path(&dir_raw).map_err(|err| err.message_with_overwrite_hint())?;
            let updated = reencrypt_private_key(
                &decrypted,
                &new_comment,
                new_pass.as_deref().map(String::as_str),
            )
            .map_err(|err| err.message().to_owned())?;
            let saved = write_key_pair(
                &dir,
                &file_name,
                &updated.private_key_openssh,
                &updated.public_key_openssh,
                allow_overwrite,
            )
            .map_err(|err| err.message_with_overwrite_hint())?;
            Ok::<_, String>((updated, saved))
        });
        let (updated, saved) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::new(CANCELLED_CODE, "cancelled")),
            joined = join => match joined {
                Ok(Ok(pair)) => pair,
                Ok(Err(message)) => return Err(business_error(message)),
                Err(_) => return Err(business_error("另存私钥任务意外中止")),
            }
        };

        let notice = match (&saved.private_path, &saved.public_path) {
            (Some(priv_p), Some(pub_p)) => format!(
                "已另存更新后的密钥对（{}）：{} 与 {}",
                if updated.encrypted {
                    "已口令保护"
                } else {
                    "无口令"
                },
                priv_p.display(),
                pub_p.display()
            ),
            _ => "已另存更新后的密钥对".into(),
        };
        notify_host(cx, "success", &notice).await;
        let local_keys = scan_local_key_options(CancellationToken::new())
            .await
            .unwrap_or_default();
        let no_local_keys = local_keys.is_empty();

        Ok(json!({
            "patch": {
                "inspectNotice": notice,
                "inspectKeyOptions": local_keys,
                "noLocalKeys": no_local_keys,
                "inspectError": "",
                "hasInspectError": false,
                "actionError": "",
                "hasError": false
            }
        }))
    }
}

/// 根据原私钥路径推导改密另存时的默认目录与防误覆建议文件名。
///
/// @author kongweiguang
fn suggested_reencrypt_target(private_path: &Path) -> (String, String) {
    let default_dir = private_path
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(default_ssh_dir);
    let suggested_name = private_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!("{n}_updated"))
        .unwrap_or_else(|| "id_updated".into());
    (default_dir, suggested_name)
}
