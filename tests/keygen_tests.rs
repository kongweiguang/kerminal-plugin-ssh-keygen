//! SSH 密钥生成器插件单元测试与端到端 JSON-RPC 协议契约测试。
//!
//! @author kongweiguang

use std::collections::{BTreeMap, BTreeSet};

use kerminal_plugin_ssh_keygen::{
    PLUGIN_ID, PLUGIN_VERSION, build_router,
    deploy::{
        DeployOutcome, build_authorized_keys_script, interpret_deploy_response,
        ssh_host_options_from_response,
    },
    keygen::{
        KeyAlgorithm, KeygenError, generate_keypair, inspect_private_key, inspect_public_key,
        reencrypt_private_key,
    },
    storage::{
        StorageError, local_key_options_from_entries, normalize_user_path, read_private_key_file,
        scan_ssh_keys_in_dir, validate_key_filename, write_key_pair, write_public_key_only,
    },
};
use serde_json::{Value, json};
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// 验证主流算法生成的 OpenSSH 密钥对均可被标准解析器回环校验且指纹一致。
///
/// @author kongweiguang
#[test]
fn generate_and_roundtrip_supported_algorithms() {
    for alg in [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::EcdsaP256,
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::Rsa2048,
    ] {
        let material = generate_keypair(alg, "alice@kerminal", None).expect("generate keypair");
        assert!(!material.encrypted);
        assert!(
            material
                .private_key_openssh
                .contains("BEGIN OPENSSH PRIVATE KEY")
        );
        assert!(material.public_key_openssh.ends_with("alice@kerminal"));
        assert!(material.fingerprint_sha256.starts_with("SHA256:"));

        let parsed_priv = PrivateKey::from_openssh(material.private_key_openssh.as_bytes())
            .expect("parse generated private key");
        let parsed_pub = PublicKey::from_openssh(&material.public_key_openssh)
            .expect("parse generated public key");
        assert_eq!(parsed_priv.public_key().key_data(), parsed_pub.key_data());
        assert_eq!(
            parsed_pub.fingerprint(HashAlg::Sha256).to_string(),
            material.fingerprint_sha256
        );
    }
}

/// 验证加密私钥生成、口令校验（缺失/错误/正确）以及修改/移除口令与注释的完整闭环。
///
/// @author kongweiguang
#[test]
fn encrypted_key_inspect_and_reencrypt_roundtrip() {
    let generated = generate_keypair(KeyAlgorithm::Ed25519, "old@host", Some("s3cr3t-pass"))
        .expect("generate encrypted key");
    assert!(generated.encrypted);

    // 未提供口令必须显式要求口令
    let err = inspect_private_key(generated.private_key_openssh.as_bytes(), None)
        .err()
        .expect("missing passphrase should fail");
    assert_eq!(err, KeygenError::PassphraseRequired);

    // 错误口令必须明确失败
    let err = inspect_private_key(generated.private_key_openssh.as_bytes(), Some("wrong"))
        .err()
        .expect("wrong passphrase should fail");
    assert_eq!(err, KeygenError::DecryptionFailed);

    // 正确口令解密并校验指纹与公钥完全一致
    let (decrypted, inspected) = inspect_private_key(
        generated.private_key_openssh.as_bytes(),
        Some("s3cr3t-pass"),
    )
    .expect("decrypt key");
    assert!(inspected.encrypted);
    assert_eq!(inspected.fingerprint_sha256, generated.fingerprint_sha256);
    assert_eq!(inspected.public_key_openssh, generated.public_key_openssh);

    // 修改注释并移除口令
    let unencrypted =
        reencrypt_private_key(&decrypted, "new@host", None).expect("remove passphrase");
    assert!(!unencrypted.encrypted);
    assert_eq!(unencrypted.fingerprint_sha256, generated.fingerprint_sha256);
    assert_eq!(unencrypted.comment, "new@host");
    let (_, re_inspected) = inspect_private_key(unencrypted.private_key_openssh.as_bytes(), None)
        .expect("load unencrypted copy");
    assert!(!re_inspected.encrypted);
    assert_eq!(re_inspected.comment, "new@host");

    // 重新加密为新口令
    let reencrypted = reencrypt_private_key(&decrypted, "prod@host", Some("new-pass-42"))
        .expect("reencrypt with new passphrase");
    assert!(reencrypted.encrypted);
    let (_, verified) = inspect_private_key(
        reencrypted.private_key_openssh.as_bytes(),
        Some("new-pass-42"),
    )
    .expect("decrypt with new passphrase");
    assert_eq!(verified.fingerprint_sha256, generated.fingerprint_sha256);
    assert_eq!(verified.comment, "prod@host");
}

/// 验证文件名校验拒绝路径穿越、非法字符、`.pub` 重复后缀与 Windows 保留名。
///
/// @author kongweiguang
#[test]
fn filename_validation_rejects_unsafe_names() {
    assert_eq!(validate_key_filename("id_ed25519").unwrap(), "id_ed25519");
    assert_eq!(validate_key_filename("prod-key_01").unwrap(), "prod-key_01");

    for bad in [
        "",
        "   ",
        "..",
        "a/b",
        "a\\b",
        "id_ed25519.pub",
        "CON",
        "nul.key",
        "bad\nname",
        "bad:name",
    ] {
        assert!(
            validate_key_filename(bad).is_err(),
            "expected invalid filename to be rejected: {bad:?}"
        );
    }
}

/// 验证安全落盘默认拒绝静默覆盖，显式覆盖后可正常读取，并检查平台私钥权限收紧。
///
/// @author kongweiguang
#[test]
fn storage_writes_safely_guards_overwrite_and_restricts_permissions() {
    let dir = tempdir().expect("tempdir");
    let first = generate_keypair(KeyAlgorithm::Ed25519, "first@host", None).unwrap();
    let second = generate_keypair(KeyAlgorithm::Ed25519, "second@host", None).unwrap();

    let saved = write_key_pair(
        dir.path(),
        "id_test",
        &first.private_key_openssh,
        &first.public_key_openssh,
        false,
    )
    .expect("initial write");
    let priv_path = saved.private_path.expect("private path");
    let pub_path = saved.public_path.expect("public path");
    assert!(priv_path.is_file());
    assert!(pub_path.is_file());

    // 默认不允许覆盖已有文件
    let conflict = write_key_pair(
        dir.path(),
        "id_test",
        &second.private_key_openssh,
        &second.public_key_openssh,
        false,
    );
    assert!(conflict.is_err());

    // 显式允许覆盖
    write_key_pair(
        dir.path(),
        "id_test",
        &second.private_key_openssh,
        &second.public_key_openssh,
        true,
    )
    .expect("explicit overwrite");

    let loaded_bytes = read_private_key_file(&priv_path).expect("read written private key");
    let (_, inspected) = inspect_private_key(&loaded_bytes, None).expect("inspect written key");
    assert_eq!(inspected.fingerprint_sha256, second.fingerprint_sha256);

    // 仅保存公钥
    let pub_only =
        write_public_key_only(dir.path(), "id_only_pub", &second.public_key_openssh, false)
            .expect("write public only");
    assert!(pub_only.private_path.is_none());
    assert!(pub_only.public_path.unwrap().is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(windows)]
    {
        // 验证 Windows 上私钥文件已移除继承且不存在 Everyone/BUILTIN\Users 宽权限。
        let output = std::process::Command::new("icacls")
            .arg(&priv_path)
            .output()
            .expect("run icacls");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            !text.contains("(I)"),
            "private key ACL should not inherit: {text}"
        );
        assert!(
            !text.contains("Everyone"),
            "private key ACL should not grant Everyone: {text}"
        );
    }
}

/// 验证 SSH 主机投影与远端部署脚本构造/结果解释的防注入与幂等行为。
///
/// @author kongweiguang
#[test]
fn deploy_helpers_filter_ssh_hosts_and_build_safe_script() {
    let response = json!({
        "hosts": [
            {"id": "h-ssh", "name": "Prod SSH", "kind": "ssh", "group_id": "g1"},
            {"id": "h-rdp", "name": "Win RDP", "kind": "rdp", "group_id": null},
            {"id": "h-local", "name": "Local", "kind": "local", "group_id": null}
        ]
    });
    let options = ssh_host_options_from_response(&response);
    assert_eq!(options.len(), 1);
    assert_eq!(options[0], json!({"label": "Prod SSH", "value": "h-ssh"}));

    // 拒绝非法/注入字符串
    assert!(build_authorized_keys_script("ssh-ed25519 invalid; rm -rf /").is_err());
    assert!(build_authorized_keys_script("ssh-ed25519 AAA\nrm -rf /").is_err());

    // 合法公钥输出纯 Base64 幂等脚本
    let key = generate_keypair(KeyAlgorithm::Ed25519, "ops@host", None).unwrap();
    let script = build_authorized_keys_script(&key.public_key_openssh).expect("build script");
    assert!(script.contains("base64 -d"));
    assert!(script.contains("grep -Fxq"));
    assert!(!script.contains("ops@host"));

    assert_eq!(
        interpret_deploy_response(&json!({"success": true, "stdout": "KERMINAL_KEY_ADDED\n"}))
            .unwrap(),
        DeployOutcome::Added
    );
    assert_eq!(
        interpret_deploy_response(
            &json!({"success": true, "stdout": "KERMINAL_KEY_ALREADY_EXISTS\n"})
        )
        .unwrap(),
        DeployOutcome::AlreadyExists
    );
    assert!(
        interpret_deploy_response(&json!({"success": false, "exitCode": 1, "stderr": "denied"}))
            .is_err()
    );
}

/// 端到端内存管道 JSON-RPC 测试：覆盖握手、打开、算法联动、生成、复制、保存、部署、查看、改密、快照、关闭与退出，
/// 并断言协议往返中绝不泄露任何私钥明文。
///
/// @author kongweiguang
#[tokio::test]
async fn end_to_end_sidecar_protocol_flow_never_leaks_private_key() {
    let (mut host_write, plugin_read) = tokio::io::duplex(64 * 1024);
    let (plugin_write, host_read) = tokio::io::duplex(64 * 1024);
    let mut host_reader = BufReader::new(host_read);

    let router = build_router().expect("build router");
    let server = tokio::spawn(async move { router.run_with_io(plugin_read, plugin_write).await });

    // 1. initialize
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:1",
            "method": "initialize",
            "params": {
                "protocol": 1,
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "host_api": "1.1.0",
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": "/tmp/test",
                "generation": 1
            }
        }),
    )
    .await;
    let init_resp = read_frame(&mut host_reader).await;
    assert_eq!(init_resp["id"], "h:1");
    assert_eq!(init_resp["result"]["plugin"]["id"], PLUGIN_ID);

    send_frame(
        &mut host_write,
        &json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
    )
    .await;

    // 2. view.open（处理插件发起的 hosts.list 反向请求）
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:2",
            "method": "view.open",
            "params": {
                "view": "keygen.panel",
                "instance": "inst-1",
                "scope": { "kind": "tool", "tool": "keygen", "tab": null, "host": null }
            }
        }),
    )
    .await;
    let open_resp =
        drive_until_response(
            &mut host_reader,
            &mut host_write,
            "h:2",
            |method, _| match method {
                "hosts.list" => json!({
                    "hosts": [{"id": "prod-1", "name": "Prod 1", "kind": "ssh", "group_id": null}]
                }),
                _ => json!({}),
            },
        )
        .await;
    assert_eq!(open_resp["result"]["data"]["algorithm"], "ed25519");
    assert_eq!(
        open_resp["result"]["data"]["sshHostOptions"][0]["value"],
        "prod-1"
    );

    // 3. algorithm_changed（默认文件名自动联动）
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:3",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "algorithm_changed",
                "data": { "algorithm": "rsa-2048", "fileName": "id_ed25519" }
            }
        }),
    )
    .await;
    let alg_resp = read_frame(&mut host_reader).await;
    assert_eq!(alg_resp["result"]["patch"]["fileName"], "id_rsa");

    // 4. generate（断言不泄露私钥明文）
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:4",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "generate",
                "data": {
                    "algorithm": "ed25519",
                    "comment": "e2e@test",
                    "usePassphrase": true,
                    "passphrase": "top-secret-passphrase",
                    "fileName": "id_ed25519"
                }
            }
        }),
    )
    .await;
    let gen_resp = read_frame(&mut host_reader).await;
    let gen_text = gen_resp.to_string();
    assert!(!gen_text.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!gen_text.contains("top-secret-passphrase"));
    assert_eq!(gen_resp["result"]["patch"]["hasKey"], true);
    assert_eq!(gen_resp["result"]["patch"]["keyEncrypted"], true);
    let generated_pub = gen_resp["result"]["patch"]["publicKey"]
        .as_str()
        .expect("publicKey")
        .to_owned();

    // 5. copy_public_key（核实 clipboard.write 收到标准公钥）
    let mut copied = String::new();
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:5",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "copy_public_key",
                "data": {}
            }
        }),
    )
    .await;
    let copy_resp = drive_until_response(
        &mut host_reader,
        &mut host_write,
        "h:5",
        |method, params| {
            if method == "clipboard.write" {
                copied = params["text"].as_str().unwrap_or_default().to_owned();
            }
            json!({})
        },
    )
    .await;
    assert_eq!(copied, generated_pub);
    assert_eq!(copy_resp["result"]["patch"]["hasCopyHint"], true);

    // 6. save_pair 到临时目录
    let dir = tempdir().expect("tempdir");
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:6",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "save_pair",
                "data": {
                    "saveDir": dir.path().to_string_lossy(),
                    "fileName": "id_e2e",
                    "allowOverwrite": false
                }
            }
        }),
    )
    .await;
    let save_resp =
        drive_until_response(&mut host_reader, &mut host_write, "h:6", |_, _| json!({})).await;
    assert!(
        save_resp["result"]["patch"]["saveNotice"]
            .as_str()
            .unwrap_or_default()
            .contains("id_e2e")
    );
    let saved_priv = dir.path().join("id_e2e");
    assert!(saved_priv.is_file());
    assert!(dir.path().join("id_e2e.pub").is_file());

    // 7. deploy_host（核实 ssh.exec 收到目标 hostId 与安全脚本）
    let mut deployed_host = String::new();
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:7",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "deploy_host",
                "data": { "deployHostId": "prod-1" }
            }
        }),
    )
    .await;
    let deploy_resp = drive_until_response(
        &mut host_reader,
        &mut host_write,
        "h:7",
        |method, params| {
            if method == "ssh.exec" {
                deployed_host = params["hostId"].as_str().unwrap_or_default().to_owned();
                json!({
                    "exitCode": 0,
                    "signal": null,
                    "success": true,
                    "stdout": "KERMINAL_KEY_ADDED\n",
                    "stderr": ""
                })
            } else {
                json!({})
            }
        },
    )
    .await;
    assert_eq!(deployed_host, "prod-1");
    assert!(
        deploy_resp["result"]["patch"]["deployNotice"]
            .as_str()
            .unwrap_or_default()
            .contains("authorized_keys")
    );

    // 8. inspect_load + inspect_save_reencrypted（加载刚保存的加密私钥并另存为无口令副本）
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:8",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "inspect_load",
                "data": {
                    "inspectPath": saved_priv.to_string_lossy(),
                    "inspectUsePassphrase": true,
                    "inspectPassphrase": "top-secret-passphrase"
                }
            }
        }),
    )
    .await;
    let inspect_resp = read_frame(&mut host_reader).await;
    assert_eq!(inspect_resp["result"]["patch"]["inspectHasKey"], true);
    assert_eq!(
        inspect_resp["result"]["patch"]["inspectPublicKey"],
        generated_pub
    );

    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:9",
            "method": "view.action",
            "params": {
                "instance": "inst-1",
                "action": "inspect_save_reencrypted",
                "data": {
                    "reencryptComment": "rotated@test",
                    "reencryptUsePassphrase": false,
                    "reencryptPassphrase": "",
                    "reencryptDir": dir.path().to_string_lossy(),
                    "reencryptFileName": "id_e2e_plain",
                    "reencryptOverwrite": false
                }
            }
        }),
    )
    .await;
    let reenc_resp =
        drive_until_response(&mut host_reader, &mut host_write, "h:9", |_, _| json!({})).await;
    assert!(
        reenc_resp["result"]["patch"]["inspectNotice"]
            .as_str()
            .unwrap_or_default()
            .contains("id_e2e_plain")
    );
    let plain_bytes = read_private_key_file(&dir.path().join("id_e2e_plain")).unwrap();
    let (_, plain_info) = inspect_private_key(&plain_bytes, None).unwrap();
    assert!(!plain_info.encrypted);
    assert_eq!(plain_info.comment, "rotated@test");

    // 9. view.snapshot 绝不含私钥
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:10",
            "method": "view.snapshot",
            "params": { "instance": "inst-1" }
        }),
    )
    .await;
    let snap_resp = read_frame(&mut host_reader).await;
    assert_eq!(snap_resp["result"]["state_version"], 1);
    assert_eq!(snap_resp["result"]["state"], json!({}));

    // 10. view.close 后再次请求应返回 -32004
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:11",
            "method": "view.close",
            "params": { "instance": "inst-1" }
        }),
    )
    .await;
    let close_resp = read_frame(&mut host_reader).await;
    assert!(close_resp.get("result").is_some());

    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:12",
            "method": "view.action",
            "params": { "instance": "inst-1", "action": "copy_public_key", "data": {} }
        }),
    )
    .await;
    let stale_resp = read_frame(&mut host_reader).await;
    assert_eq!(stale_resp["error"]["code"], -32004);

    // 11. shutdown 洁净退出
    send_frame(
        &mut host_write,
        &json!({ "jsonrpc": "2.0", "id": "h:13", "method": "shutdown", "params": {} }),
    )
    .await;
    let shut_resp = read_frame(&mut host_reader).await;
    assert_eq!(shut_resp["id"], "h:13");
    server
        .await
        .expect("server join")
        .expect("server clean exit");
}

/// 当本机存在系统 `ssh-keygen` 时，实测校验插件生成的无口令与带口令 OpenSSH 私钥及文件权限与系统 OpenSSH 完全互通。
///
/// @author kongweiguang
#[test]
fn openssh_cli_interop_verifies_fingerprint_passphrase_and_permissions() {
    let probe = std::process::Command::new("ssh-keygen").arg("-?").output();
    if probe.is_err() {
        return;
    }
    let dir = tempdir().expect("tempdir");

    // 1. 无口令 Ed25519
    let ed = generate_keypair(KeyAlgorithm::Ed25519, "interop@kerminal", None).unwrap();
    let ed_saved = write_key_pair(
        dir.path(),
        "id_interop_ed",
        &ed.private_key_openssh,
        &ed.public_key_openssh,
        false,
    )
    .unwrap();
    let ed_priv = ed_saved.private_path.unwrap();
    let fp_out = std::process::Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(&ed_priv)
        .output()
        .expect("ssh-keygen -l");
    assert!(
        fp_out.status.success(),
        "ssh-keygen -l failed: {}",
        String::from_utf8_lossy(&fp_out.stderr)
    );
    let fp_stdout = String::from_utf8_lossy(&fp_out.stdout);
    assert!(
        fp_stdout.contains(&ed.fingerprint_sha256),
        "fingerprint mismatch: expected {} in {fp_stdout}",
        ed.fingerprint_sha256
    );

    // 2. 带口令 ECDSA P-256（同时检验私钥 ACL 与解密派生公钥一致）
    let ecdsa = generate_keypair(
        KeyAlgorithm::EcdsaP256,
        "interop-enc@kerminal",
        Some("pass-123"),
    )
    .unwrap();
    let ecdsa_saved = write_key_pair(
        dir.path(),
        "id_interop_ecdsa",
        &ecdsa.private_key_openssh,
        &ecdsa.public_key_openssh,
        false,
    )
    .unwrap();
    let ecdsa_priv = ecdsa_saved.private_path.unwrap();
    let pub_out = std::process::Command::new("ssh-keygen")
        .args(["-y", "-P", "pass-123", "-f"])
        .arg(&ecdsa_priv)
        .output()
        .expect("ssh-keygen -y");
    assert!(
        pub_out.status.success(),
        "ssh-keygen -y failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let derived_pub = String::from_utf8_lossy(&pub_out.stdout);
    let expected_key_part = ecdsa
        .public_key_openssh
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        derived_pub.trim().starts_with(&expected_key_part),
        "derived public key mismatch: got {derived_pub}, expected prefix {expected_key_part}"
    );
}

/// 向插件写入单条 NDJSON 协议帧。
async fn send_frame(writer: &mut tokio::io::DuplexStream, value: &Value) {
    let mut bytes = serde_json::to_vec(value).expect("serialize frame");
    bytes.push(b'\n');
    writer.write_all(&bytes).await.expect("write frame");
    writer.flush().await.expect("flush frame");
}

/// 从插件读取单条 NDJSON 协议帧。
async fn read_frame(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
    let mut line = String::new();
    let count = reader.read_line(&mut line).await.expect("read frame");
    assert!(count > 0, "unexpected EOF from plugin");
    serde_json::from_str(&line).expect("parse json frame")
}

/// 驱动插件双向请求直到收到目标宿主请求 `expected_id` 的响应帧。
async fn drive_until_response<F>(
    reader: &mut BufReader<tokio::io::DuplexStream>,
    writer: &mut tokio::io::DuplexStream,
    expected_id: &str,
    mut host_handler: F,
) -> Value
where
    F: FnMut(&str, &Value) -> Value,
{
    loop {
        let frame = read_frame(reader).await;
        if frame.get("id").and_then(Value::as_str) == Some(expected_id)
            && (frame.get("result").is_some() || frame.get("error").is_some())
        {
            return frame;
        }
        if let Some(method) = frame.get("method").and_then(Value::as_str)
            && let Some(id) = frame.get("id").and_then(Value::as_str)
        {
            let params = frame.get("params").cloned().unwrap_or_else(|| json!({}));
            let result = host_handler(method, &params);
            send_frame(
                writer,
                &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            )
            .await;
        }
    }
}

/// 验证路径规范化（`~` 展开、Windows 引号清理）、结构化冲突错误与常见误选私钥格式的精准提示。
///
/// @author kongweiguang
#[test]
fn path_normalization_format_diagnostics_and_deploy_script_hardening() {
    let quoted = normalize_user_path("  \"/tmp/demo\"  ").expect("strip quotes");
    assert_eq!(quoted, std::path::PathBuf::from("/tmp/demo"));
    assert!(normalize_user_path("   ").is_err());
    assert!(normalize_user_path("bad\0path").is_err());

    if let Some(home) = dirs::home_dir() {
        assert_eq!(normalize_user_path("~").unwrap(), home);
        assert_eq!(normalize_user_path("~/.ssh").unwrap(), home.join(".ssh"));
    }

    // 结构化已存在冲突区分保存场景与快捷导出场景文案
    let dir = tempdir().expect("tempdir");
    let key = generate_keypair(KeyAlgorithm::Ed25519, "diag@host", None).unwrap();
    write_public_key_only(dir.path(), "dup", &key.public_key_openssh, false).unwrap();
    let conflict = write_public_key_only(dir.path(), "dup", &key.public_key_openssh, false)
        .expect_err("duplicate should fail");
    assert!(matches!(conflict, StorageError::AlreadyExists(_)));
    assert!(conflict.message_with_overwrite_hint().contains("允许覆盖"));
    assert!(
        conflict
            .message_for_export()
            .contains("修改本地私钥保护口令 / 注释")
    );

    // 误选 .pub 公钥、PuTTY .ppk、传统 PEM 均给出针对性提示
    let pub_err = inspect_private_key(key.public_key_openssh.as_bytes(), None)
        .err()
        .expect("public key should fail");
    assert!(pub_err.message().contains("公钥文件"));

    let ppk_err = inspect_private_key(b"PuTTY-User-Key-File-3: ssh-ed25519\n", None)
        .err()
        .expect("ppk should fail");
    assert!(ppk_err.message().contains("PuTTY"));

    let pem_err = inspect_private_key(
        b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
        None,
    )
    .err()
    .expect("legacy pem should fail");
    assert!(pem_err.message().contains("ssh-keygen -p -o"));

    // 远端部署脚本兼顾 BSD base64 -D 回退与缺尾换行符修复
    let script = build_authorized_keys_script(&key.public_key_openssh).expect("script");
    assert!(script.contains("base64 -D"));
    assert!(script.contains("tail -c 1 ~/.ssh/authorized_keys"));
}

/// 验证读取已加密私钥但未开启口令开关时，插件自动推送 `view.update` 展开口令输入区。
///
/// @author kongweiguang
#[tokio::test]
async fn inspect_encrypted_key_auto_reveals_passphrase_field() {
    let (mut host_write, plugin_read) = tokio::io::duplex(64 * 1024);
    let (plugin_write, host_read) = tokio::io::duplex(64 * 1024);
    let mut host_reader = BufReader::new(host_read);

    let router = build_router().expect("build router");
    let server = tokio::spawn(async move { router.run_with_io(plugin_read, plugin_write).await });

    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:1",
            "method": "initialize",
            "params": {
                "protocol": 1,
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "host_api": "1.1.0",
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": "/tmp/test",
                "generation": 1
            }
        }),
    )
    .await;
    let _ = read_frame(&mut host_reader).await;
    send_frame(
        &mut host_write,
        &json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
    )
    .await;

    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:2",
            "method": "view.open",
            "params": {
                "view": "keygen.panel",
                "instance": "inst-auto",
                "scope": { "kind": "tool", "tool": "keygen", "tab": null, "host": null }
            }
        }),
    )
    .await;
    let _ = drive_until_response(
        &mut host_reader,
        &mut host_write,
        "h:2",
        |_, _| json!({"hosts": []}),
    )
    .await;

    let dir = tempdir().expect("tempdir");
    let enc = generate_keypair(KeyAlgorithm::Ed25519, "auto@host", Some("secret-1")).unwrap();
    let saved = write_key_pair(
        dir.path(),
        "id_enc",
        &enc.private_key_openssh,
        &enc.public_key_openssh,
        false,
    )
    .unwrap();
    let priv_path = saved.private_path.unwrap();

    // 刻意不开启 inspectUsePassphrase，观察插件是否通过 view.update 自动展开
    let mut auto_revealed = false;
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:3",
            "method": "view.action",
            "params": {
                "instance": "inst-auto",
                "action": "inspect_load",
                "data": {
                    "inspectPath": format!("\"{}\"", priv_path.display()),
                    "inspectUsePassphrase": false,
                    "inspectPassphrase": ""
                }
            }
        }),
    )
    .await;
    let resp = drive_until_response(
        &mut host_reader,
        &mut host_write,
        "h:3",
        |method, params| {
            if method == "view.update"
                && params.pointer("/patch/inspectUsePassphrase") == Some(&Value::Bool(true))
            {
                auto_revealed = true;
            }
            json!({})
        },
    )
    .await;
    assert!(
        auto_revealed,
        "expected plugin to auto-reveal passphrase switch"
    );
    assert_eq!(resp["error"]["code"], -32100);

    send_frame(
        &mut host_write,
        &json!({ "jsonrpc": "2.0", "id": "h:4", "method": "shutdown", "params": {} }),
    )
    .await;
    let _ = read_frame(&mut host_reader).await;
    server.await.expect("join").expect("clean exit");
}

/// 验证 `ssh_host_options_from_response` 兼容旧响应并按统一可搜索格式拼接 `username`/`host`/`port`/`group_name`。
///
/// @author kongweiguang
#[test]
fn ssh_host_options_formats_searchable_labels_and_fallbacks() {
    let response = json!({
        "hosts": [
            {
                "id": "h-legacy",
                "name": "Prod SSH",
                "kind": "ssh",
                "group_id": "g1"
            },
            {
                "id": "h-default-port",
                "name": "生产网关",
                "kind": "ssh",
                "username": "root",
                "host": "10.0.1.5",
                "port": 22
            },
            {
                "id": "h-full",
                "name": "生产网关",
                "kind": "ssh",
                "username": "root",
                "host": "10.0.1.5",
                "port": 2222,
                "group_name": "核心机房"
            },
            {
                "id": "h-no-user",
                "name": "测试节点",
                "kind": "ssh",
                "host": "192.168.1.9",
                "port": 2200,
                "group_name": "测试环境"
            },
            {
                "id": "h-ipv6",
                "name": "IPv6 节点",
                "kind": "ssh",
                "username": "ops",
                "host": "2001:db8::1",
                "port": 2222
            },
            {
                "id": "h-same-name",
                "name": "10.0.0.8",
                "kind": "ssh",
                "host": "10.0.0.8",
                "port": 22,
                "group_name": "默认组"
            },
            {
                "id": "h-rdp",
                "name": "Windows",
                "kind": "rdp",
                "host": "10.0.0.9"
            }
        ]
    });

    let options = ssh_host_options_from_response(&response);
    assert_eq!(options.len(), 6);
    assert_eq!(
        options[0],
        json!({"label": "Prod SSH", "value": "h-legacy"})
    );
    assert_eq!(
        options[1],
        json!({"label": "生产网关 · root@10.0.1.5", "value": "h-default-port"})
    );
    assert_eq!(
        options[2],
        json!({"label": "生产网关 · root@10.0.1.5:2222 [核心机房]", "value": "h-full"})
    );
    assert_eq!(
        options[3],
        json!({"label": "测试节点 · 192.168.1.9:2200 [测试环境]", "value": "h-no-user"})
    );
    assert_eq!(
        options[4],
        json!({"label": "IPv6 节点 · ops@[2001:db8::1]:2222", "value": "h-ipv6"})
    );
    assert_eq!(
        options[5],
        json!({"label": "10.0.0.8 [默认组]", "value": "h-same-name"})
    );
}

/// 验证本地 `~/.ssh` 只读扫描：正确聚合配对私钥+`.pub`、仅私钥、仅公钥，并跳过配置/指纹/临时文件与子目录。
///
/// @author kongweiguang
#[test]
fn scan_ssh_dir_aggregates_keys_and_skips_non_key_files() {
    let dir = tempdir().expect("tempdir");

    // 1. 配对的 Ed25519（带口令加密私钥 + .pub）
    let ed = generate_keypair(KeyAlgorithm::Ed25519, "ed@local", Some("pass-ed")).unwrap();
    write_key_pair(
        dir.path(),
        "id_ed25519",
        &ed.private_key_openssh,
        &ed.public_key_openssh,
        false,
    )
    .unwrap();

    // 2. 仅私钥（OpenSSH RSA-2048，无 .pub）
    let rsa = generate_keypair(KeyAlgorithm::Rsa2048, "rsa@local", None).unwrap();
    std::fs::write(
        dir.path().join("id_rsa"),
        rsa.private_key_openssh.as_bytes(),
    )
    .unwrap();

    // 3. 仅私钥（传统 PEM，无算法头与 .pub）
    std::fs::write(
        dir.path().join("legacy_key"),
        b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();

    // 4. 仅 .pub 公钥
    let ecdsa = generate_keypair(KeyAlgorithm::EcdsaP256, "pubonly@local", None).unwrap();
    write_public_key_only(dir.path(), "deploy_only", &ecdsa.public_key_openssh, false).unwrap();

    // 5. 应跳过的噪声文件与子目录
    std::fs::write(
        dir.path().join("known_hosts"),
        b"github.com ssh-ed25519 AAA\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("known_hosts.old"),
        b"gitlab.com ssh-ed25519 AAA\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("config"), b"Host *\n  User root\n").unwrap();
    std::fs::write(dir.path().join("config.bak"), b"Host demo\n").unwrap();
    std::fs::write(
        dir.path().join("authorized_keys"),
        ecdsa.public_key_openssh.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("authorized_keys2"),
        ecdsa.public_key_openssh.as_bytes(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".kerminal-keygen-1.tmp"),
        ed.private_key_openssh.as_bytes(),
    )
    .unwrap();
    std::fs::write(dir.path().join("random_notes.txt"), b"not a key").unwrap();
    std::fs::create_dir(dir.path().join("nested")).unwrap();
    std::fs::write(
        dir.path().join("nested").join("id_nested"),
        ed.private_key_openssh.as_bytes(),
    )
    .unwrap();

    let entries = scan_ssh_keys_in_dir(dir.path());
    let labels: Vec<String> = entries.iter().map(|e| e.display_label()).collect();
    assert_eq!(entries.len(), 4, "unexpected entries: {labels:?}");

    // id_ed25519 排第一
    assert_eq!(entries[0].name, "id_ed25519");
    assert_eq!(entries[0].display_label(), "id_ed25519 · Ed25519 · 有公钥");
    assert!(entries[0].private_path.is_some());
    assert!(entries[0].public_path.is_some());

    // id_rsa 排第二（默认名优先）
    assert_eq!(entries[1].name, "id_rsa");
    assert_eq!(entries[1].display_label(), "id_rsa · RSA-2048 · 仅私钥");
    assert!(entries[1].private_path.is_some());
    assert!(entries[1].public_path.is_none());

    // 其余按名称排序
    assert_eq!(entries[2].name, "deploy_only");
    assert_eq!(
        entries[2].display_label(),
        "deploy_only · ECDSA P-256 · 仅公钥"
    );
    assert!(entries[2].private_path.is_none());
    assert!(entries[2].public_path.is_some());

    assert_eq!(entries[3].name, "legacy_key");
    assert_eq!(entries[3].display_label(), "legacy_key · 仅私钥");

    let options = local_key_options_from_entries(&entries);
    assert_eq!(options.len(), 4);
    assert_eq!(options[0]["label"], "id_ed25519 · Ed25519 · 有公钥");
    assert_eq!(
        options[0]["value"],
        dir.path().join("id_ed25519").to_string_lossy().as_ref()
    );

    // 单独校验 inspect_public_key 解析一致性
    let summary = inspect_public_key(ed.public_key_openssh.as_bytes()).expect("parse .pub");
    assert_eq!(summary.fingerprint_sha256, ed.fingerprint_sha256);
    assert_eq!(summary.algorithm_badge, "Ed25519");
    assert_eq!(summary.comment, "ed@local");
}

/// 端到端测试：选中带 `.pub` 的加密本地密钥无需口令即可直接解析公钥、复制并部署到已保存 SSH 主机；
/// 同时验证手动加载 `.pub` 与选中加密仅私钥时自动展开口令输入。
///
/// @author kongweiguang
#[tokio::test]
async fn inspect_local_key_with_pub_previews_and_deploys_without_passphrase() {
    let (mut host_write, plugin_read) = tokio::io::duplex(64 * 1024);
    let (plugin_write, host_read) = tokio::io::duplex(64 * 1024);
    let mut host_reader = BufReader::new(host_read);

    let router = build_router().expect("build router");
    let server = tokio::spawn(async move { router.run_with_io(plugin_read, plugin_write).await });

    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:1",
            "method": "initialize",
            "params": {
                "protocol": 1,
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "host_api": "1.1.0",
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": "/tmp/test",
                "generation": 1
            }
        }),
    )
    .await;
    let _ = read_frame(&mut host_reader).await;
    send_frame(
        &mut host_write,
        &json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
    )
    .await;

    // 打开面板：验证 hosts.list 格式化标签与 inspectKeyOptions 返回
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:2",
            "method": "view.open",
            "params": {
                "view": "keygen.panel",
                "instance": "inst-local",
                "scope": { "kind": "tool", "tool": "keygen", "tab": null, "host": null }
            }
        }),
    )
    .await;
    let open_resp =
        drive_until_response(
            &mut host_reader,
            &mut host_write,
            "h:2",
            |method, _| match method {
                "hosts.list" => json!({
                    "hosts": [{
                        "id": "gw-1",
                        "name": "生产网关",
                        "kind": "ssh",
                        "username": "root",
                        "host": "10.0.1.5",
                        "port": 2222,
                        "group_name": "生产"
                    }]
                }),
                _ => json!({}),
            },
        )
        .await;
    assert_eq!(
        open_resp["result"]["data"]["sshHostOptions"][0]["label"],
        "生产网关 · root@10.0.1.5:2222 [生产]"
    );
    assert!(open_resp["result"]["data"]["inspectKeyOptions"].is_array());

    // 准备带口令加密私钥 + .pub 的本地密钥对
    let dir = tempdir().expect("tempdir");
    let enc_pair =
        generate_keypair(KeyAlgorithm::Ed25519, "ops@prod", Some("very-secret-pass")).unwrap();
    let saved = write_key_pair(
        dir.path(),
        "id_prod_enc",
        &enc_pair.private_key_openssh,
        &enc_pair.public_key_openssh,
        false,
    )
    .unwrap();
    let priv_path = saved.private_path.unwrap();
    let pub_path = saved.public_path.unwrap();

    // 1. 触发 inspect_select_local：无需任何口令直接从 .pub 解析指纹与公钥
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:3",
            "method": "view.action",
            "params": {
                "instance": "inst-local",
                "action": "inspect_select_local",
                "data": { "inspectLocalKey": priv_path.to_string_lossy() }
            }
        }),
    )
    .await;
    let select_resp = read_frame(&mut host_reader).await;
    let select_text = select_resp.to_string();
    assert!(!select_text.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert_eq!(select_resp["result"]["patch"]["inspectHasKey"], true);
    assert_eq!(select_resp["result"]["patch"]["inspectPublicOnly"], true);
    assert_eq!(
        select_resp["result"]["patch"]["inspectHasPrivateFile"],
        true
    );
    assert_eq!(
        select_resp["result"]["patch"]["inspectHasPrivateKey"],
        false
    );
    assert_eq!(
        select_resp["result"]["patch"]["inspectFingerprint"],
        enc_pair.fingerprint_sha256
    );
    assert_eq!(
        select_resp["result"]["patch"]["inspectPublicKey"],
        enc_pair.public_key_openssh
    );

    // 2. 免口令预览状态下直接部署公钥到 SSH 主机
    let mut deployed_host_id = String::new();
    let mut deployed_cmd = String::new();
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:4",
            "method": "view.action",
            "params": {
                "instance": "inst-local",
                "action": "inspect_deploy_host",
                "data": { "inspectDeployHostId": "gw-1" }
            }
        }),
    )
    .await;
    let deploy_resp = drive_until_response(
        &mut host_reader,
        &mut host_write,
        "h:4",
        |method, params| {
            if method == "ssh.exec" {
                deployed_host_id = params["hostId"].as_str().unwrap_or_default().to_owned();
                deployed_cmd = params["command"].as_str().unwrap_or_default().to_owned();
                json!({
                    "exitCode": 0,
                    "signal": null,
                    "success": true,
                    "stdout": "KERMINAL_KEY_ADDED\n",
                    "stderr": ""
                })
            } else {
                json!({})
            }
        },
    )
    .await;
    assert_eq!(deployed_host_id, "gw-1");
    assert!(deployed_cmd.contains("authorized_keys"));
    assert!(
        deploy_resp["result"]["patch"]["inspectDeployNotice"]
            .as_str()
            .unwrap_or_default()
            .contains("authorized_keys")
    );

    // 3. 手动把 .pub 路径交给 inspect_load，同样免口令解析成功
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:5",
            "method": "view.action",
            "params": {
                "instance": "inst-local",
                "action": "inspect_load",
                "data": {
                    "inspectPath": pub_path.to_string_lossy(),
                    "inspectUsePassphrase": false,
                    "inspectPassphrase": ""
                }
            }
        }),
    )
    .await;
    let manual_pub_resp = read_frame(&mut host_reader).await;
    assert_eq!(manual_pub_resp["result"]["patch"]["inspectHasKey"], true);
    assert_eq!(
        manual_pub_resp["result"]["patch"]["inspectPublicKey"],
        enc_pair.public_key_openssh
    );

    // 4. 选中缺少 .pub 的加密仅私钥：自动展开口令框并提示输入口令
    let priv_only_path = dir.path().join("id_enc_only");
    std::fs::write(&priv_only_path, enc_pair.private_key_openssh.as_bytes()).unwrap();
    send_frame(
        &mut host_write,
        &json!({
            "jsonrpc": "2.0",
            "id": "h:6",
            "method": "view.action",
            "params": {
                "instance": "inst-local",
                "action": "inspect_select_local",
                "data": { "inspectLocalKey": priv_only_path.to_string_lossy() }
            }
        }),
    )
    .await;
    let need_pass_resp = read_frame(&mut host_reader).await;
    assert_eq!(
        need_pass_resp["result"]["patch"]["inspectUsePassphrase"],
        true
    );
    assert_eq!(need_pass_resp["result"]["patch"]["inspectHasKey"], false);
    assert!(
        !need_pass_resp["result"]["patch"]["inspectHint"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );

    send_frame(
        &mut host_write,
        &json!({ "jsonrpc": "2.0", "id": "h:7", "method": "shutdown", "params": {} }),
    )
    .await;
    let _ = read_frame(&mut host_reader).await;
    server.await.expect("join").expect("clean exit");
}

/// 校验 `kerminal-plugin.json`、`resources/views/panel.json` 与中英 `l10n` 资源完整性、数据绑定与合法图标名。
///
/// @author kongweiguang
#[test]
fn panel_manifest_and_l10n_integrity() {
    let manifest: Value =
        serde_json::from_str(include_str!("../kerminal-plugin.json")).expect("parse manifest");
    let panel: Value =
        serde_json::from_str(include_str!("../resources/views/panel.json")).expect("parse panel");
    let zh_cn: BTreeMap<String, String> =
        serde_json::from_str(include_str!("../resources/l10n/zh-CN.json")).expect("parse zh-CN");
    let en: BTreeMap<String, String> =
        serde_json::from_str(include_str!("../resources/l10n/en.json")).expect("parse en");

    // 1. 清单版本与权限声明核对（与 Cargo.toml 包版本保持一致）
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    let permissions: BTreeSet<&str> = manifest["permissions"]
        .as_array()
        .expect("permissions array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for required in ["full-access", "clipboard.write", "hosts.list", "ssh.exec"] {
        assert!(
            permissions.contains(required),
            "missing required permission: {required}"
        );
    }

    // 2. 中英文键集合完全一致且非空，核对新版 Tab 标题消除歧义
    let zh_keys: BTreeSet<&String> = zh_cn.keys().collect();
    let en_keys: BTreeSet<&String> = en.keys().collect();
    assert_eq!(zh_keys, en_keys, "zh-CN and en l10n key sets diverged");
    for (key, value) in &zh_cn {
        assert!(!value.trim().is_empty(), "empty zh-CN l10n value for {key}");
    }
    for (key, value) in &en {
        assert!(!value.trim().is_empty(), "empty en l10n value for {key}");
    }
    assert_eq!(
        zh_cn.get("tab.generate").map(String::as_str),
        Some("生成新密钥")
    );
    assert_eq!(en.get("tab.generate").map(String::as_str), Some("New Key"));
    assert_eq!(
        zh_cn.get("tab.inspect").map(String::as_str),
        Some("本地已有密钥")
    );
    assert_eq!(
        en.get("tab.inspect").map(String::as_str),
        Some("Existing Keys")
    );

    // 3. 遍历 panel.json 与 manifest，核实所有 %key%、$binding 与 icon 名称均合法有效
    let data_keys: BTreeSet<&str> = panel["data"]
        .as_object()
        .expect("panel data object")
        .keys()
        .map(String::as_str)
        .collect();
    let valid_icons: BTreeSet<&str> = [
        "icon.svg",
        "key-round",
        "sparkles",
        "trash",
        "copy",
        "save",
        "file-key",
        "refresh-cw",
        "upload",
        "lock-open",
        "shield-check",
    ]
    .into_iter()
    .collect();

    let mut used_l10n_keys: BTreeSet<String> = BTreeSet::new();
    collect_and_verify_json_refs(&manifest, &zh_cn, None, &valid_icons, &mut used_l10n_keys);
    collect_and_verify_json_refs(
        &panel["root"],
        &zh_cn,
        Some(&data_keys),
        &valid_icons,
        &mut used_l10n_keys,
    );

    // 确保没有废弃未使用的 l10n 键残留
    for key in zh_cn.keys() {
        assert!(
            used_l10n_keys.contains(key),
            "unused l10n key in zh-CN.json / en.json: {key}"
        );
    }
}

/// 递归校验 JSON 节点中的 `%l10n%` 引用、`$data` 绑定与 `icon` 图标名。
///
/// @author kongweiguang
fn collect_and_verify_json_refs(
    value: &Value,
    l10n: &BTreeMap<String, String>,
    data_keys: Option<&BTreeSet<&str>>,
    valid_icons: &BTreeSet<&str>,
    used_l10n_keys: &mut BTreeSet<String>,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "icon"
                    && let Some(icon_name) = v.as_str()
                {
                    assert!(
                        valid_icons.contains(icon_name),
                        "unverified icon name: {icon_name}"
                    );
                }
                if let Some(binding_set) = data_keys {
                    if k == "bind"
                        && let Some(name) = v.as_str()
                    {
                        assert!(
                            binding_set.contains(name),
                            "missing panel.data entry for bind: {name}"
                        );
                    }
                    if let Some(s) = v.as_str()
                        && let Some(binding) = s.strip_prefix('$')
                    {
                        assert!(
                            binding_set.contains(binding),
                            "missing panel.data entry for ${binding} (in field {k})"
                        );
                    }
                }
                collect_and_verify_json_refs(v, l10n, data_keys, valid_icons, used_l10n_keys);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_and_verify_json_refs(item, l10n, data_keys, valid_icons, used_l10n_keys);
            }
        }
        Value::String(text) => {
            if let Some(key) = text
                .strip_prefix('%')
                .and_then(|rest| rest.strip_suffix('%'))
                && !key.is_empty()
            {
                assert!(l10n.contains_key(key), "missing l10n key: {key}");
                used_l10n_keys.insert(key.to_owned());
            }
        }
        _ => {}
    }
}
