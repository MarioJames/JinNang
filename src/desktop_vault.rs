//! Desktop vault IPC bridge and in-memory authenticated session.
//!
//! The session holds verified key material for one vault until the window is
//! closed or the user locks it explicitly. Reveal/copy/export never unlock
//! silently: without an explicit successful `Unlock` they report
//! `auth_required`.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use age::secrecy::SecretString;
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::KeyMaterial;
use crate::input;
use crate::refs::{EntryRef, Reference, valid_field_name};
use crate::run;
use crate::schema::{self, EntryType, Fields};
use crate::seal;
use crate::selector::{self, Labels};
use crate::store::{EntryRecord, Vault, VaultBusy, check_description};

#[derive(Default)]
pub struct DesktopSession {
    inner: Option<(Uuid, KeyMaterial)>,
}

impl DesktopSession {
    pub fn new() -> Self {
        Self { inner: None }
    }

    pub fn is_unlocked_for(&self, vault_id: Uuid) -> bool {
        matches!(&self.inner, Some((id, _)) if *id == vault_id)
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner.is_some()
    }

    pub fn lock(&mut self) {
        self.inner = None;
    }

    fn keys_for(&self, vault_id: Uuid) -> Option<&KeyMaterial> {
        self.inner
            .as_ref()
            .filter(|(id, _)| *id == vault_id)
            .map(|(_, keys)| keys)
    }
}

#[derive(Deserialize)]
pub struct Message {
    pub id: u32,
    #[serde(flatten)]
    pub action: Action,
    pub passphrase: Option<Zeroizing<String>>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMode {
    Passphrase,
    System,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    List,
    Unlock {
        mode: UnlockMode,
        secret: Zeroizing<String>,
    },
    Lock,
    Reveal {
        target: Target,
        version: Option<u32>,
        #[serde(default)]
        deleted: bool,
    },
    Copy {
        reference: String,
    },
    CopySecret {
        target: Target,
        version: Option<u32>,
        field: String,
        #[serde(default)]
        deleted: bool,
    },
    ExportField {
        target: Target,
        version: Option<u32>,
        field: String,
        #[serde(default)]
        deleted: bool,
    },
    Create {
        ty: EntryType,
        details: Details,
        fields: Fields,
        public: BTreeSet<String>,
    },
    Edit {
        target: Target,
        details: Details,
    },
    Rotate {
        target: Target,
        fields: Fields,
        remove: BTreeSet<String>,
    },
    Delete {
        target: Target,
    },
    Restore {
        target: Target,
    },
    BatchDelete {
        targets: Vec<Target>,
    },
    Purge {
        targets: Vec<Target>,
    },
}

#[derive(Deserialize)]
pub struct Details {
    reference: String,
    labels: Vec<String>,
    description: String,
}

impl Details {
    fn parse(self) -> Result<(EntryRef, Labels, Option<String>)> {
        let name = Reference::parse_entry(self.reference.trim()).map_err(|_| {
            anyhow::anyhow!("引用须以 jn:// 开头，使用小写字母、数字或路径分隔符。")
        })?;
        let mut labels = Labels::new();
        for label in self
            .labels
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let (key, value) = selector::parse_label(label)
                .map_err(|_| anyhow::anyhow!("标签格式无效。请每行填写一个标签，例如 env=dev。"))?;
            ensure!(
                labels.insert(key, value).is_none(),
                "同一个标签名称只能填写一次。"
            );
        }
        let description = self.description.trim();
        let description = if description.is_empty() {
            None
        } else {
            check_description(description)
                .map_err(|_| anyhow::anyhow!("用途说明须填写在一行内，最多 500 个字符。"))?;
            Some(description.to_owned())
        };
        Ok((name, labels, description))
    }
}

#[derive(Deserialize)]
pub struct Target {
    id: Uuid,
    reference: String,
    version: u32,
    updated_at: String,
}

impl Target {
    fn entry(&self, vault: &Vault, deleted: bool) -> Result<EntryRecord> {
        let name = Reference::parse_entry(&self.reference)
            .map_err(|_| anyhow::anyhow!("凭证引用无效，请刷新列表。"))?;
        let record = if deleted {
            vault.find_deleted(&self.id.to_string()).ok()
        } else {
            vault.find(&name)
        };
        let matches = |e: &&EntryRecord| {
            e.id == self.id
                && e.entry_ref == name
                && e.current == self.version
                && e.updated_at == self.updated_at
        };
        record.filter(matches).cloned().ok_or_else(|| {
            anyhow::anyhow!("此凭证已在其他窗口或命令行中更改，请关闭表单、刷新列表后重试。")
        })
    }
}

pub fn ok(data: Value) -> Value {
    json!({ "status": "ok", "data": data })
}

pub fn error(message: &str) -> Value {
    json!({ "status": "error", "message": message })
}

fn open_vault(dir: &Path, exclusive: bool) -> std::result::Result<Vault, Value> {
    match Vault::open(dir, exclusive) {
        Ok(vault) => Ok(vault),
        Err(err) if err.is::<VaultBusy>() => {
            Err(error("凭证库正在被其他操作使用。请在该操作结束后重试。"))
        }
        Err(_) => Err(error(
            "无法验证或打开凭证库。请在终端运行 jinnang verify 检查凭证库。",
        )),
    }
}

pub fn dispatch(
    dir: &Path,
    session: &mut DesktopSession,
    action: Action,
    passphrase: Option<Zeroizing<String>>,
) -> Value {
    dispatch_inner(dir, session, action, passphrase, &authenticate_system)
}

/// Test entry point with an injected system-password verifier, so PAM
/// success/failure paths are covered without touching real accounts.
pub fn dispatch_with_auth<F>(
    dir: &Path,
    session: &mut DesktopSession,
    action: Action,
    passphrase: Option<Zeroizing<String>>,
    verify_system: F,
) -> Value
where
    F: Fn(&Zeroizing<String>) -> bool,
{
    dispatch_inner(dir, session, action, passphrase, &verify_system)
}

fn dispatch_inner(
    dir: &Path,
    session: &mut DesktopSession,
    action: Action,
    passphrase: Option<Zeroizing<String>>,
    verify_system: &dyn Fn(&Zeroizing<String>) -> bool,
) -> Value {
    match Vault::is_initialized(dir) {
        Ok(true) => {}
        Ok(false) => return json!({ "status": "uninitialized" }),
        Err(_) => return error("无法访问凭证库。请检查凭证库的位置和访问权限。"),
    }
    match action {
        Action::List => match open_vault(dir, false) {
            Ok(vault) => list(&vault, session),
            Err(reply) => reply,
        },
        Action::Lock => {
            session.lock();
            ok(json!({ "unlocked": false }))
        }
        Action::Unlock { mode, secret } => unlock(dir, session, mode, &secret, verify_system),
        Action::Reveal {
            target,
            version,
            deleted,
        } => reveal(dir, session, target, version, deleted),
        Action::Copy { .. } | Action::CopySecret { .. } | Action::ExportField { .. } => {
            error("此操作无法修改凭证。")
        }
        action => write_dispatch(dir, session, action, passphrase),
    }
}

fn unlock(
    dir: &Path,
    session: &mut DesktopSession,
    mode: UnlockMode,
    secret: &Zeroizing<String>,
    verify_system: &dyn Fn(&Zeroizing<String>) -> bool,
) -> Value {
    let vault = match open_vault(dir, false) {
        Ok(vault) => vault,
        Err(reply) => return reply,
    };
    let keys = match mode {
        UnlockMode::Passphrase => {
            let passphrase = SecretString::from(secret.to_string());
            match vault.unlock(&passphrase) {
                Ok(keys) => keys,
                Err(_) => return error("无法用此主口令解锁，请核对后重试。"),
            }
        }
        UnlockMode::System => {
            let enrolled = seal::path(dir).map(|p| p.exists()).unwrap_or(false);
            if !enrolled {
                return error("此凭证库未开启免交互解锁，请使用凭证库主口令。");
            }
            if !verify_system(secret) {
                return error("本机登录密码验证失败，请核对后重试。");
            }
            let sealed = match input::stored_passphrase(dir) {
                Ok(Some(passphrase)) => passphrase,
                _ => return error("无法自动解锁凭证库，请使用凭证库主口令。"),
            };
            match vault.unlock(&sealed) {
                Ok(keys) => keys,
                Err(_) => return error("无法用此主口令解锁，请核对后重试。"),
            }
        }
    };
    session.inner = Some((vault.meta.vault_id, keys));
    ok(json!({ "unlocked": true }))
}

fn audit_access(
    vault: &Vault,
    event: &str,
    entry: &EntryRecord,
    version: u32,
    deleted: bool,
    fields: &[String],
    field: Option<&str>,
) {
    let mut record = json!({
        "event": event,
        "ref": entry.entry_ref.to_string(),
        "entry_id": entry.id,
        "version": version,
        "deleted": deleted,
        "fields": fields,
        "caller": crate::store::submitter(),
        "session": run::session_hints(),
    });
    if let Some(field) = field {
        record["field"] = json!(field);
    }
    let _ = vault.audit(record);
}

fn reveal(
    dir: &Path,
    session: &DesktopSession,
    target: Target,
    version: Option<u32>,
    deleted: bool,
) -> Value {
    let vault = match open_vault(dir, false) {
        Ok(vault) => vault,
        Err(reply) => return reply,
    };
    let Some(keys) = session.keys_for(vault.meta.vault_id) else {
        return json!({ "status": "auth_required" });
    };
    let entry = match target.entry(&vault, deleted) {
        Ok(entry) => entry,
        Err(err) => return error(&err.to_string()),
    };
    let payload = match vault.read_record_at(&keys.age, &entry, version) {
        Ok(payload) => payload,
        Err(_) => {
            return error("无法读取当前版本。请在终端运行 jinnang verify --deep 检查凭证。");
        }
    };
    let actual_version = version.unwrap_or(entry.current);
    audit_access(
        &vault,
        "desktop.reveal",
        &entry,
        actual_version,
        deleted,
        &payload.fields.keys().cloned().collect::<Vec<_>>(),
        None,
    );
    let mut fields_map = Map::new();
    for (name, value) in &payload.fields {
        let is_secret = schema::is_secret(entry.ty, name, &payload.public_fields);
        if payload.binary_fields.contains(name) {
            let size = match schema::decode_binary(value) {
                Ok(bytes) => bytes.len(),
                Err(_) => return error("此文件字段无法读取。请运行 jinnang verify 检查凭证。"),
            };
            fields_map.insert(
                name.clone(),
                json!({ "kind": "binary", "secret": is_secret, "size": size }),
            );
        } else {
            let multiline =
                value.contains('\n') || entry.ty.spec(name).is_some_and(|spec| spec.multiline);
            fields_map.insert(
                name.clone(),
                json!({
                    "kind": "text",
                    "secret": is_secret,
                    "value": value.as_str(),
                    "multiline": multiline,
                }),
            );
        }
    }
    ok(json!({
        "id": entry.id,
        "version": actual_version,
        "fields": Value::Object(fields_map),
    }))
}

pub enum SecretRead {
    AuthRequired,
    Ready(Zeroizing<String>),
    Error(Value),
}

pub fn read_secret_for_copy(
    dir: &Path,
    session: &DesktopSession,
    target: Target,
    version: Option<u32>,
    field: &str,
    deleted: bool,
) -> SecretRead {
    let vault = match open_vault(dir, false) {
        Ok(vault) => vault,
        Err(reply) => return SecretRead::Error(reply),
    };
    let Some(keys) = session.keys_for(vault.meta.vault_id) else {
        return SecretRead::AuthRequired;
    };
    let entry = match target.entry(&vault, deleted) {
        Ok(entry) => entry,
        Err(err) => return SecretRead::Error(error(&err.to_string())),
    };
    let payload = match vault.read_record_at(&keys.age, &entry, version) {
        Ok(payload) => payload,
        Err(_) => {
            return SecretRead::Error(error(
                "无法读取当前版本。请在终端运行 jinnang verify --deep 检查凭证。",
            ));
        }
    };
    if payload.binary_fields.contains(field) {
        return SecretRead::Error(error("文件字段请使用「导出保存」。"));
    }
    let Some(value) = payload.fields.get(field) else {
        return SecretRead::Error(error("此凭证没有该字段。"));
    };
    let value = Zeroizing::new(value.to_string());
    audit_access(
        &vault,
        "desktop.copy_secret",
        &entry,
        version.unwrap_or(entry.current),
        deleted,
        &[field.to_string()],
        Some(field),
    );
    SecretRead::Ready(value)
}

pub enum ExportRead {
    AuthRequired,
    Ready {
        suggested_name: String,
        bytes: Zeroizing<Vec<u8>>,
    },
    Error(Value),
}

pub fn read_field_for_export(
    dir: &Path,
    session: &DesktopSession,
    target: Target,
    version: Option<u32>,
    field: &str,
    deleted: bool,
) -> ExportRead {
    let vault = match open_vault(dir, false) {
        Ok(vault) => vault,
        Err(reply) => return ExportRead::Error(reply),
    };
    let Some(keys) = session.keys_for(vault.meta.vault_id) else {
        return ExportRead::AuthRequired;
    };
    let entry = match target.entry(&vault, deleted) {
        Ok(entry) => entry,
        Err(err) => return ExportRead::Error(error(&err.to_string())),
    };
    let payload = match vault.read_record_at(&keys.age, &entry, version) {
        Ok(payload) => payload,
        Err(_) => {
            return ExportRead::Error(error(
                "无法读取当前版本。请在终端运行 jinnang verify --deep 检查凭证。",
            ));
        }
    };
    let Some(value) = payload.fields.get(field) else {
        return ExportRead::Error(error("此凭证没有该字段。"));
    };
    let bytes = if payload.binary_fields.contains(field) {
        match schema::decode_binary(value) {
            Ok(bytes) => bytes,
            Err(_) => return ExportRead::Error(error("此文件字段无法导出。")),
        }
    } else {
        Zeroizing::new(value.as_bytes().to_vec())
    };
    let suggested_name = suggested_filename(&entry, field);
    audit_access(
        &vault,
        "desktop.export_secret",
        &entry,
        version.unwrap_or(entry.current),
        deleted,
        &[field.to_string()],
        Some(field),
    );
    ExportRead::Ready {
        suggested_name,
        bytes,
    }
}

fn sanitize_name_part(part: &str) -> String {
    let cleaned: String = part
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    cleaned.trim_matches(|c| c == '.' || c == '-').to_string()
}

fn suggested_filename(entry: &EntryRecord, field: &str) -> String {
    let leaf = entry.entry_ref.path.rsplit('/').next().unwrap_or("export");
    let leaf = sanitize_name_part(leaf);
    let leaf = if leaf.is_empty() {
        "export".to_string()
    } else {
        leaf
    };
    let field = sanitize_name_part(field);
    let field = if field.is_empty() {
        "field".to_string()
    } else {
        field
    };
    format!("{leaf}-{field}")
}

/// Atomically writes exported bytes with owner-only permissions.
pub fn write_exported_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("export path has no parent")?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("export");
    let tmp = dir.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_dispatch(
    dir: &Path,
    session: &mut DesktopSession,
    action: Action,
    passphrase: Option<Zeroizing<String>>,
) -> Value {
    let mut vault = match open_vault(dir, true) {
        Ok(vault) => vault,
        Err(reply) => return reply,
    };
    if let Some(keys) = session.keys_for(vault.meta.vault_id) {
        return run_write(&mut vault, keys, action);
    }
    let (secret, manual) = match passphrase {
        Some(input) => (SecretString::from(input.to_string()), true),
        None => match input::stored_passphrase(dir) {
            Ok(Some(passphrase)) => (passphrase, false),
            Ok(None) => return json!({ "status": "passphrase" }),
            Err(_) => {
                return json!({
                    "status": "passphrase",
                    "message": "无法自动解锁凭证库，请输入主口令。"
                });
            }
        },
    };
    let keys = match vault.unlock(&secret) {
        Ok(keys) => keys,
        Err(_) => {
            let message = if manual {
                "无法用此主口令解锁，请核对后重试。"
            } else {
                "无法自动解锁凭证库，请输入主口令。"
            };
            return json!({ "status": "passphrase", "message": message });
        }
    };
    drop(secret);
    run_write(&mut vault, &keys, action)
}

fn run_write(vault: &mut Vault, keys: &KeyMaterial, action: Action) -> Value {
    if !matches!(action, Action::Purge { .. }) {
        crate::purge_expired(vault, keys);
    }
    match apply(vault, keys, action) {
        Ok(data) => ok(data),
        Err(err) => error(&err.to_string()),
    }
}

fn list(vault: &Vault, session: &DesktopSession) -> Value {
    let mut entries: Vec<_> = vault.entries().collect();
    entries.sort_by(|a, b| a.entry_ref.cmp(&b.entry_ref));
    let deleted: Vec<_> = vault
        .deleted()
        .into_iter()
        .map(|entry| {
            let mut data = crate::entry_json(entry);
            data["purge_after"] = json!(crate::purge_after_str(entry));
            data
        })
        .collect();
    let types: Vec<_> = EntryType::value_variants()
        .iter()
        .map(|ty| {
            let fields: Vec<_> = ty
                .fields()
                .iter()
                .map(|field| {
                    json!({
                        "name": field.name, "required": field.required,
                        "secret": field.secret, "multiline": field.multiline,
                    })
                })
                .collect();
            json!({ "id": ty, "fields": fields })
        })
        .collect();
    let enrolled = seal::path(&vault.dir)
        .map(|path| path.exists())
        .unwrap_or(false);
    ok(json!({
        "entries": entries.into_iter().map(crate::entry_json).collect::<Vec<_>>(),
        "deleted": deleted,
        "types": types,
        "auth": {
            "unlocked": session.is_unlocked_for(vault.meta.vault_id),
            "enrolled": enrolled,
            "system_auth_available": system_auth_available(&vault.dir),
            "username": current_username(),
        },
    }))
}

fn write_error<T>(result: Result<T>) -> Result<T> {
    result.map_err(|_| anyhow::anyhow!("无法确认写入结果。请刷新凭证库并检查条目的状态。"))
}

fn apply(vault: &mut Vault, keys: &KeyMaterial, action: Action) -> Result<Value> {
    let id = match action {
        Action::Create {
            ty,
            details,
            mut fields,
            public,
        } => {
            let (name, labels, description) = details.parse()?;
            ensure!(
                vault.find(&name).is_none(),
                "该引用已有凭证，请使用另一名称。"
            );
            validate_fields(ty, &mut fields, &public)?;
            let candidate = write_error(vault.submit(
                &name,
                ty,
                fields,
                public,
                BTreeSet::new(),
                labels,
                description,
                false,
            ))?;
            write_error(vault.activate(keys, &candidate.id))?.id
        }
        Action::Edit { target, details } => {
            let entry = target.entry(vault, false)?;
            let (name, labels, description) = details.parse()?;
            ensure!(
                name == entry.entry_ref || vault.find(&name).is_none(),
                "该引用已有凭证，请使用另一名称。"
            );
            write_error(vault.edit_details(keys, &entry.entry_ref, name, labels, description))?;
            entry.id
        }
        Action::Rotate {
            target,
            fields,
            remove,
        } => {
            let entry = target.entry(vault, false)?;
            ensure!(
                !fields.is_empty() || !remove.is_empty(),
                "请填写至少一个要替换的字段。"
            );
            let (_, mut payload) =
                vault
                    .read_current(&keys.age, &entry.entry_ref)
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "无法读取当前版本。请在终端运行 jinnang verify --deep 检查凭证。"
                        )
                    })?;
            for name in &remove {
                payload.fields.remove(name);
                payload.binary_fields.remove(name);
                payload.public_fields.remove(name);
            }
            for (name, value) in fields {
                payload.binary_fields.remove(&name);
                payload.fields.insert(name, value);
            }
            validate_fields(entry.ty, &mut payload.fields, &payload.public_fields)?;
            let candidate = write_error(vault.submit(
                &entry.entry_ref,
                entry.ty,
                payload.fields,
                payload.public_fields,
                payload.binary_fields,
                Labels::new(),
                None,
                true,
            ))?;
            write_error(vault.activate(keys, &candidate.id))?.id
        }
        Action::Delete { target } => {
            let entry = target.entry(vault, false)?;
            let id = write_error(vault.remove(keys, &entry.entry_ref))?;
            return Ok(audited(vault, "rm", &entry, id));
        }
        Action::Restore { target } => {
            let entry = target.entry(vault, true)?;
            ensure!(
                vault.find(&entry.entry_ref).is_none(),
                "已有同名凭证。请先修改现有凭证的引用，再恢复这条凭证。"
            );
            let entry = write_error(vault.restore_deleted(keys, entry.id))?;
            return Ok(audited(vault, "trash.restore", &entry, entry.id));
        }
        Action::BatchDelete { targets } => {
            let ids = selected_ids(vault, &targets, false)?;
            let moved = write_error(vault.remove_many(keys, &ids))?;
            return Ok(audit_batch(vault, "rm", &moved, false));
        }
        Action::Purge { targets } => {
            let ids = selected_ids(vault, &targets, true)?;
            let purged = write_error(vault.purge_deleted(keys, &ids))?;
            return Ok(audit_batch(
                vault,
                "trash.purge",
                &purged.entries,
                !purged.cleanup_errors.is_empty(),
            ));
        }
        _ => anyhow::bail!("此操作无法修改凭证。"),
    };
    Ok(json!({ "id": id }))
}

fn selected_ids(vault: &Vault, targets: &[Target], deleted: bool) -> Result<BTreeSet<Uuid>> {
    ensure!(!targets.is_empty(), "请选择凭证后再试。");
    let mut ids = BTreeSet::new();
    for target in targets {
        let entry = target.entry(vault, deleted)?;
        ensure!(ids.insert(entry.id), "选择中有重复条目，请刷新后重试。");
    }
    Ok(ids)
}

fn audit_batch(vault: &Vault, event: &str, entries: &[EntryRecord], cleanup_failed: bool) -> Value {
    let mut audit_failed = false;
    for entry in entries {
        audit_failed |= crate::audit_delete(vault, event, entry).is_err();
    }
    let warning = match (cleanup_failed, audit_failed) {
        (true, true) => Some("部分凭证文件和操作记录处理失败。请运行 jinnang verify 检查凭证库。"),
        (true, false) => {
            Some("条目已从回收站移除，但部分凭证文件未能删除。请运行 jinnang verify 检查。")
        }
        (false, true) => Some("凭证已更新，但部分操作记录未能写入。"),
        (false, false) => None,
    };
    json!({ "count": entries.len(), "warning": warning })
}

fn validate_fields(ty: EntryType, fields: &mut Fields, public: &BTreeSet<String>) -> Result<()> {
    ensure!(
        fields.keys().all(|name| valid_field_name(name)),
        "字段名须以字母或下划线开头，其余字符可用字母、数字和下划线。"
    );
    schema::normalize(ty, fields, public)
        .map_err(|_| anyhow::anyhow!("字段内容不符合该凭证类型的要求，请检查必填项和字段格式。"))
}

fn audited(vault: &Vault, event: &str, entry: &EntryRecord, id: Uuid) -> Value {
    let warning = crate::audit_delete(vault, event, entry)
        .err()
        .map(|_| "凭证已更新，但使用记录未能写入。");
    json!({ "id": id, "warning": warning })
}

/// Username of the current UID, from `/etc/passwd` (fallback: `USER`/`LOGNAME`).
pub fn current_username() -> Option<String> {
    let uid = rustix::process::getuid().as_raw();
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut parts = line.split(':');
            let (Some(name), Some(_), Some(uid_text)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if uid_text.parse::<u32>().ok() == Some(uid) && !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    std::env::var("USER")
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| {
            std::env::var("LOGNAME")
                .ok()
                .filter(|name| !name.is_empty())
        })
}

pub fn system_auth_available(dir: &Path) -> bool {
    let enrolled = seal::path(dir).map(|path| path.exists()).unwrap_or(false);
    enrolled && current_username().is_some() && pam_available()
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn pam_available() -> bool {
    pam_impl::PamLib::open().is_some()
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn pam_available() -> bool {
    false
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn authenticate_system(secret: &Zeroizing<String>) -> bool {
    pam_impl::authenticate(secret)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn authenticate_system(_secret: &Zeroizing<String>) -> bool {
    false
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod pam_impl {
    use std::ffi::{CString, c_char, c_int, c_void};

    use zeroize::Zeroizing;

    const PAM_SUCCESS: c_int = 0;
    const PAM_OPEN_ERR: c_int = 1;
    const PAM_SERVICE_ERR: c_int = 3;
    const PAM_SYSTEM_ERR: c_int = 4;
    const PAM_CONV_ERR: c_int = 19;
    const PAM_PROMPT_ECHO_OFF: c_int = 1;
    const PAM_PROMPT_ECHO_ON: c_int = 2;
    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 0;

    type PamStartFn = unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const PamConversation,
        *mut *mut c_void,
    ) -> c_int;
    type PamAuthenticateFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type PamEndFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type PamConvFn = unsafe extern "C" fn(
        c_int,
        *const *const PamMessage,
        *mut *mut PamResponse,
        *mut c_void,
    ) -> c_int;

    #[repr(C)]
    struct PamMessage {
        msg_style: c_int,
        msg: *const c_char,
    }

    #[repr(C)]
    struct PamResponse {
        resp: *mut c_char,
        resp_retcode: c_int,
    }

    #[repr(C)]
    struct PamConversation {
        conv: Option<PamConvFn>,
        appdata_ptr: *mut c_void,
    }

    struct ConvState {
        password: Zeroizing<Vec<u8>>,
    }

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    }

    pub struct PamLib {
        handle: *mut c_void,
        start: PamStartFn,
        authenticate: PamAuthenticateFn,
        end: PamEndFn,
    }

    impl PamLib {
        pub fn open() -> Option<Self> {
            unsafe {
                let lib_name = CString::new("libpam.so.0").ok()?;
                let handle = dlopen(lib_name.as_ptr(), RTLD_NOW | RTLD_LOCAL);
                if handle.is_null() {
                    return None;
                }
                let load = |name: &str| -> Option<*mut c_void> {
                    let symbol = CString::new(name).ok()?;
                    let ptr = dlsym(handle, symbol.as_ptr());
                    if ptr.is_null() { None } else { Some(ptr) }
                };
                let (Some(start_ptr), Some(auth_ptr), Some(end_ptr)) =
                    (load("pam_start"), load("pam_authenticate"), load("pam_end"))
                else {
                    dlclose(handle);
                    return None;
                };
                Some(Self {
                    handle,
                    start: std::mem::transmute::<*mut c_void, PamStartFn>(start_ptr),
                    authenticate: std::mem::transmute::<*mut c_void, PamAuthenticateFn>(auth_ptr),
                    end: std::mem::transmute::<*mut c_void, PamEndFn>(end_ptr),
                })
            }
        }
    }

    impl Drop for PamLib {
        fn drop(&mut self) {
            unsafe {
                dlclose(self.handle);
            }
        }
    }

    unsafe extern "C" fn conv_callback(
        num_msg: c_int,
        msg: *const *const PamMessage,
        resp: *mut *mut PamResponse,
        appdata_ptr: *mut c_void,
    ) -> c_int {
        unsafe {
            if num_msg <= 0 || msg.is_null() || resp.is_null() || appdata_ptr.is_null() {
                return PAM_CONV_ERR;
            }
            let state = &*(appdata_ptr as *const ConvState);
            let responses =
                calloc(num_msg as usize, std::mem::size_of::<PamResponse>()) as *mut PamResponse;
            if responses.is_null() {
                return PAM_CONV_ERR;
            }
            for i in 0..num_msg as usize {
                let message = *msg.add(i);
                if message.is_null() {
                    continue;
                }
                let slot = responses.add(i);
                (*slot).resp_retcode = 0;
                match (*message).msg_style {
                    PAM_PROMPT_ECHO_OFF => {
                        let len = state.password.len();
                        let buf = calloc(len + 1, 1) as *mut c_char;
                        if !buf.is_null() {
                            std::ptr::copy_nonoverlapping(
                                state.password.as_ptr(),
                                buf.cast::<u8>(),
                                len,
                            );
                            *buf.add(len) = 0;
                            (*slot).resp = buf;
                        }
                    }
                    PAM_PROMPT_ECHO_ON => {
                        let buf = calloc(1, 1) as *mut c_char;
                        if !buf.is_null() {
                            (*slot).resp = buf;
                        }
                    }
                    _ => {
                        (*slot).resp = std::ptr::null_mut();
                    }
                }
            }
            *resp = responses;
            PAM_SUCCESS
        }
    }

    pub fn authenticate(secret: &Zeroizing<String>) -> bool {
        if secret.is_empty() || secret.contains('\0') {
            return false;
        }
        let Some(username) = super::current_username() else {
            return false;
        };
        let (Ok(username_c), Some(lib)) = (CString::new(username.as_str()), PamLib::open()) else {
            return false;
        };
        for service in ["login", "other"] {
            let Ok(service_c) = CString::new(service) else {
                continue;
            };
            let mut state = Box::new(ConvState {
                password: Zeroizing::new(secret.as_bytes().to_vec()),
            });
            let conversation = PamConversation {
                conv: Some(conv_callback),
                appdata_ptr: Box::as_mut(&mut state) as *mut ConvState as *mut c_void,
            };
            let mut handle: *mut c_void = std::ptr::null_mut();
            let start_rc = unsafe {
                (lib.start)(
                    service_c.as_ptr(),
                    username_c.as_ptr(),
                    &conversation,
                    &mut handle,
                )
            };
            if start_rc != PAM_SUCCESS || handle.is_null() {
                state.password.as_mut_slice().fill(0);
                continue;
            }
            let auth_rc = unsafe { (lib.authenticate)(handle, 0) };
            unsafe {
                (lib.end)(handle, auth_rc);
            }
            state.password.as_mut_slice().fill(0);
            if auth_rc == PAM_SUCCESS {
                return true;
            }
            if !matches!(auth_rc, PAM_OPEN_ERR | PAM_SERVICE_ERR | PAM_SYSTEM_ERR) {
                return false;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "test-only passphrase";
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn target_from(value: &Value) -> Target {
        serde_json::from_value(json!({
            "id": value["id"],
            "reference": value["ref"],
            "version": value["version"],
            "updated_at": value["updated_at"],
        }))
        .unwrap()
    }

    fn fields(pairs: &[(&str, &str)]) -> Fields {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
            .collect()
    }

    struct Fixture {
        _root: tempfile::TempDir,
        dir: std::path::PathBuf,
        token_target: Target,
        binary_target: Target,
        deleted_target: Target,
    }

    const BINARY_BYTES: &[u8] = &[0, 1, 2, 250, b'x'];

    fn fixture(phrase: &str) -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vault");
        let secret = SecretString::from(phrase.to_owned());
        Vault::init(&dir, &secret, &root.path().join("recovery")).unwrap();
        let mut vault = Vault::open(&dir, true).unwrap();
        let keys = vault.unlock(&secret).unwrap();

        let add = |vault: &mut Vault,
                   reference: &str,
                   ty: EntryType,
                   value: Fields,
                   binary: BTreeSet<String>,
                   rotate: bool| {
            let name = Reference::parse_entry(reference).unwrap();
            let candidate = vault
                .submit(
                    &name,
                    ty,
                    value,
                    BTreeSet::new(),
                    binary,
                    Labels::new(),
                    None,
                    rotate,
                )
                .unwrap();
            vault.activate(&keys, &candidate.id).unwrap()
        };

        let token_ref = "jn://test/service";
        add(
            &mut vault,
            token_ref,
            EntryType::ApiToken,
            fields(&[
                ("token", "old-test-token"),
                ("base_url", "https://example.test"),
            ]),
            BTreeSet::new(),
            false,
        );
        let current = add(
            &mut vault,
            token_ref,
            EntryType::ApiToken,
            fields(&[
                ("token", "new-test-token"),
                ("base_url", "https://example.test"),
            ]),
            BTreeSet::new(),
            true,
        );
        let binary = add(
            &mut vault,
            "jn://test/blob",
            EntryType::Generic,
            [
                ("data".to_string(), schema::encode_binary(BINARY_BYTES)),
                (
                    "note".to_string(),
                    Zeroizing::new("line1\nline2".to_string()),
                ),
            ]
            .into(),
            ["data".to_string()].into(),
            false,
        );
        add(
            &mut vault,
            "jn://test/gone",
            EntryType::ApiToken,
            fields(&[("token", "deleted-token-value")]),
            BTreeSet::new(),
            false,
        );
        let gone_ref = Reference::parse_entry("jn://test/gone").unwrap();
        vault.remove(&keys, &gone_ref).unwrap();
        let deleted = vault.deleted()[0].clone();

        let token_target = target_from(&crate::entry_json(&current));
        let binary_target = target_from(&crate::entry_json(&binary));
        let deleted_target = target_from(&crate::entry_json(&deleted));
        Fixture {
            _root: root,
            dir,
            token_target,
            binary_target,
            deleted_target,
        }
    }

    fn unlock_phrase(dir: &Path, session: &mut DesktopSession, phrase: &str) -> Value {
        dispatch(
            dir,
            session,
            Action::Unlock {
                mode: UnlockMode::Passphrase,
                secret: Zeroizing::new(phrase.to_string()),
            },
            None,
        )
    }

    fn reveal_action(target: &Target, version: Option<u32>, deleted: bool) -> Action {
        Action::Reveal {
            target: serde_json::from_value(
                serde_json::to_value(json!({
                    "id": target.id,
                    "reference": target.reference,
                    "version": target.version,
                    "updated_at": target.updated_at,
                }))
                .unwrap(),
            )
            .unwrap(),
            version,
            deleted,
        }
    }

    fn clone_target(target: &Target) -> Target {
        serde_json::from_value(json!({
            "id": target.id,
            "reference": target.reference,
            "version": target.version,
            "updated_at": target.updated_at,
        }))
        .unwrap()
    }

    #[test]
    fn batch_deletion_validates_the_whole_selection_and_purges_only_selected_artifacts() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vault");
        let passphrase = SecretString::from("batch test passphrase".to_owned());
        Vault::init(&dir, &passphrase, &root.path().join("recovery")).unwrap();
        let mut vault = Vault::open(&dir, true).unwrap();
        let keys = vault.unlock(&passphrase).unwrap();

        let submit = |vault: &Vault, name: &EntryRef, rotate| {
            vault
                .submit(
                    name,
                    EntryType::ApiToken,
                    [("token".into(), "fixture token".to_owned().into())].into(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    Labels::new(),
                    None,
                    rotate,
                )
                .unwrap()
                .id
        };
        let target = |entry: &EntryRecord| target_from(&crate::entry_json(entry));
        let first_ref = Reference::parse_entry("jn://team/first").unwrap();
        let second_ref = Reference::parse_entry("jn://team/second").unwrap();
        let first = submit(&vault, &first_ref, false);
        vault.activate(&keys, &first).unwrap();
        let version_two = submit(&vault, &first_ref, true);
        let first = vault.activate(&keys, &version_two).unwrap();
        let second = submit(&vault, &second_ref, false);
        let second = vault.activate(&keys, &second).unwrap();
        let pending = submit(&vault, &first_ref, true);

        vault
            .describe(&keys, &second_ref, Some("changed outside selection".into()))
            .unwrap();
        let seq = vault.manifest.seq;
        assert!(
            apply(
                &mut vault,
                &keys,
                Action::BatchDelete {
                    targets: vec![target(&first), target(&second)],
                }
            )
            .is_err()
        );
        assert_eq!(vault.manifest.seq, seq);
        assert_eq!(vault.entries().count(), 2);

        let current_second = vault.find(&second_ref).unwrap().clone();
        let moved = apply(
            &mut vault,
            &keys,
            Action::BatchDelete {
                targets: vec![target(&first), target(&current_second)],
            },
        )
        .unwrap();
        assert_eq!(moved["count"], 2);
        assert_eq!(vault.manifest.seq, seq + 1);
        let trash: Vec<_> = vault.deleted().into_iter().cloned().collect();
        assert_eq!(trash.len(), 2);

        let replacement = submit(&vault, &first_ref, false);
        let replacement = vault.activate(&keys, &replacement).unwrap();
        let replacement_pending = submit(&vault, &first_ref, true);
        assert!(
            apply(
                &mut vault,
                &keys,
                Action::Purge {
                    targets: vec![target(&trash[0]), target(&replacement)],
                }
            )
            .is_err()
        );
        assert_eq!(vault.deleted().len(), 2);

        let result = apply(
            &mut vault,
            &keys,
            Action::Purge {
                targets: trash.iter().map(target).collect(),
            },
        )
        .unwrap();
        assert_eq!(result["count"], 2);
        assert!(result["warning"].is_null());
        assert!(vault.deleted().is_empty());
        assert_eq!(vault.find(&first_ref).unwrap().id, replacement.id);
        for entry in trash {
            assert!(!dir.join("entries").join(entry.id.to_string()).exists());
        }
        for suffix in ["age", "json"] {
            assert!(
                !dir.join("pending")
                    .join(format!("{pending}.{suffix}"))
                    .exists()
            );
        }
        let candidates = vault.pending().unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, replacement_pending);
        assert!(vault.verify(Some(&keys.age)).unwrap().problems.is_empty());
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert_eq!(audit.matches("\"event\":\"trash.purge\"").count(), 2);
    }

    #[test]
    fn desktop_write_keeps_secrets_out_of_responses_and_rejects_stale_updates() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vault");
        let phrase = "test-only passphrase";
        let keys = SecretString::from(phrase.to_owned());
        Vault::init(&dir, &keys, &root.path().join("recovery")).unwrap();
        let create = || Action::Create {
            ty: EntryType::ApiToken,
            details: Details {
                reference: "jn://test/service".into(),
                labels: vec!["env=test".into()],
                description: "fixture".into(),
            },
            fields: [
                ("token".into(), "old-test-token".to_owned().into()),
                ("base_url".into(), "https://example.test".to_owned().into()),
            ]
            .into(),
            public: BTreeSet::new(),
        };
        let mut session = DesktopSession::new();
        let reply = dispatch(
            &dir,
            &mut session,
            create(),
            Some("wrong".to_owned().into()),
        );
        assert_eq!(reply["status"], "passphrase");
        assert!(
            Vault::open(&dir, false)
                .unwrap()
                .pending()
                .unwrap()
                .is_empty()
        );
        let reply = dispatch(&dir, &mut session, create(), Some(phrase.to_owned().into()));
        assert_eq!(reply["status"], "ok", "{reply}");
        let mut list_session = DesktopSession::new();
        let list = dispatch(&dir, &mut list_session, Action::List, None);
        assert!(!list.to_string().contains("old-test-token"));
        let item = &list["data"]["entries"][0];
        assert_eq!(item["secret_fields"], json!(["token"]));

        let rotate = |target| Action::Rotate {
            target,
            fields: [("token".into(), "new-test-token".to_owned().into())].into(),
            remove: BTreeSet::new(),
        };
        let reply = dispatch(
            &dir,
            &mut session,
            rotate(target_from(item)),
            Some(phrase.to_owned().into()),
        );
        assert_eq!(reply["status"], "ok", "{reply}");
        let reply = dispatch(
            &dir,
            &mut session,
            rotate(target_from(item)),
            Some(phrase.to_owned().into()),
        );
        assert_eq!(reply["status"], "error");
        assert!(!reply.to_string().contains("new-test-token"));

        let vault = Vault::open(&dir, false).unwrap();
        let key = vault.unlock(&keys).unwrap();
        let entry_ref = Reference::parse_entry("jn://test/service").unwrap();
        let (_, current) = vault.read_current(&key.age, &entry_ref).unwrap();
        let (_, earlier) = vault.read_at(&key.age, &entry_ref, Some(1)).unwrap();
        assert_eq!(current.fields["token"].as_str(), "new-test-token");
        assert_eq!(current.fields["base_url"].as_str(), "https://example.test");
        assert_eq!(earlier.fields["token"].as_str(), "old-test-token");
        assert_eq!(vault.find(&entry_ref).unwrap().current, 2);
    }

    #[test]
    fn locked_session_never_reveals_even_with_passphrase_file() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let phrase = "env-file-only passphrase 123";
        let fix = fixture(phrase);
        let file = fix._root.path().join("phrase.txt");
        std::fs::write(&file, format!("{phrase}\n")).unwrap();
        let mut session = DesktopSession::new();
        unsafe {
            std::env::set_var("JINNANG_PASSPHRASE_FILE", &file);
        }
        let reveal = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.token_target, None, false),
            None,
        );
        let copy = read_secret_for_copy(
            &fix.dir,
            &session,
            clone_target(&fix.token_target),
            None,
            "token",
            false,
        );
        let export = read_field_for_export(
            &fix.dir,
            &session,
            clone_target(&fix.token_target),
            None,
            "token",
            false,
        );
        unsafe {
            std::env::remove_var("JINNANG_PASSPHRASE_FILE");
        }
        assert_eq!(reveal, json!({ "status": "auth_required" }));
        assert!(matches!(copy, SecretRead::AuthRequired));
        assert!(matches!(export, ExportRead::AuthRequired));
        assert!(!session.is_unlocked());
    }

    #[test]
    fn wrong_passphrase_rejected_correct_unlock_reveals_versions_and_lock_relocks() {
        let fix = fixture(PHRASE);
        let mut session = DesktopSession::new();

        let wrong = unlock_phrase(&fix.dir, &mut session, "not the passphrase");
        assert_eq!(wrong["status"], "error");
        assert_eq!(wrong["message"], "无法用此主口令解锁，请核对后重试。");
        assert!(!session.is_unlocked());

        let before = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.token_target, None, false),
            None,
        );
        assert_eq!(before, json!({ "status": "auth_required" }));

        let unlocked = unlock_phrase(&fix.dir, &mut session, PHRASE);
        assert_eq!(unlocked, ok(json!({ "unlocked": true })));
        assert!(session.is_unlocked());

        let current = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.token_target, None, false),
            None,
        );
        assert_eq!(current["status"], "ok", "{current}");
        assert_eq!(current["data"]["version"], 2);
        assert_eq!(
            current["data"]["fields"]["token"]["value"],
            "new-test-token"
        );
        assert_eq!(current["data"]["fields"]["token"]["kind"], "text");
        assert_eq!(current["data"]["fields"]["token"]["secret"], true);
        assert_eq!(current["data"]["fields"]["base_url"]["secret"], false);
        assert_eq!(current["data"]["fields"]["token"]["multiline"], false);

        let history = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.token_target, Some(1), false),
            None,
        );
        assert_eq!(history["data"]["version"], 1);
        assert_eq!(
            history["data"]["fields"]["token"]["value"],
            "old-test-token"
        );

        let deleted = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.deleted_target, None, true),
            None,
        );
        assert_eq!(deleted["status"], "ok", "{deleted}");
        assert_eq!(
            deleted["data"]["fields"]["token"]["value"],
            "deleted-token-value"
        );

        let binary = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.binary_target, None, false),
            None,
        );
        assert_eq!(binary["data"]["fields"]["data"]["kind"], "binary");
        assert_eq!(binary["data"]["fields"]["data"]["size"], BINARY_BYTES.len());
        assert!(binary["data"]["fields"]["data"].get("value").is_none());
        let encoded = schema::encode_binary(BINARY_BYTES).to_string();
        assert!(!binary.to_string().contains(&encoded));
        assert_eq!(binary["data"]["fields"]["note"]["multiline"], true);
        assert_eq!(binary["data"]["fields"]["note"]["value"], "line1\nline2");

        let locked = dispatch(&fix.dir, &mut session, Action::Lock, None);
        assert_eq!(locked, ok(json!({ "unlocked": false })));
        assert!(!session.is_unlocked());
        let after = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.token_target, None, false),
            None,
        );
        assert_eq!(after, json!({ "status": "auth_required" }));
    }

    #[test]
    fn copy_and_export_helpers_audit_without_values_and_write_private_file() {
        let fix = fixture(PHRASE);
        let mut session = DesktopSession::new();
        assert_eq!(
            unlock_phrase(&fix.dir, &mut session, PHRASE)["status"],
            "ok"
        );

        let copied = read_secret_for_copy(
            &fix.dir,
            &session,
            clone_target(&fix.token_target),
            None,
            "token",
            false,
        );
        match &copied {
            SecretRead::Ready(value) => assert_eq!(value.as_str(), "new-test-token"),
            _ => panic!("expected Ready copy"),
        }

        let binary_copy = read_secret_for_copy(
            &fix.dir,
            &session,
            clone_target(&fix.binary_target),
            None,
            "data",
            false,
        );
        match binary_copy {
            SecretRead::Error(reply) => {
                assert_eq!(reply["message"], "文件字段请使用「导出保存」。");
            }
            _ => panic!("expected binary copy error"),
        }

        let text_export = read_field_for_export(
            &fix.dir,
            &session,
            clone_target(&fix.token_target),
            None,
            "token",
            false,
        );
        let (suggested, bytes) = match text_export {
            ExportRead::Ready {
                suggested_name,
                bytes,
            } => (suggested_name, bytes),
            _ => panic!("expected Ready export"),
        };
        assert_eq!(suggested, "service-token");
        assert_eq!(bytes.as_slice(), b"new-test-token");

        let binary_export = read_field_for_export(
            &fix.dir,
            &session,
            clone_target(&fix.binary_target),
            None,
            "data",
            false,
        );
        let (binary_name, binary_bytes) = match binary_export {
            ExportRead::Ready {
                suggested_name,
                bytes,
            } => (suggested_name, bytes),
            _ => panic!("expected Ready binary export"),
        };
        assert_eq!(binary_name, "blob-data");
        assert_eq!(binary_bytes.as_slice(), BINARY_BYTES);

        let out = fix._root.path().join("exported.bin");
        write_exported_file(&out, &binary_bytes).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), BINARY_BYTES);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let revealed = dispatch(
            &fix.dir,
            &mut session,
            reveal_action(&fix.token_target, None, false),
            None,
        );
        assert_eq!(revealed["status"], "ok", "{revealed}");
        let audit = std::fs::read_to_string(fix.dir.join("audit.jsonl")).unwrap();
        for event in [
            "desktop.reveal",
            "desktop.copy_secret",
            "desktop.export_secret",
        ] {
            assert!(audit.contains(event), "audit missing {event}");
        }
        for secret in [
            "new-test-token",
            "old-test-token",
            "deleted-token-value",
            "line1",
        ] {
            assert!(!audit.contains(secret), "audit leaked {secret}");
        }
        let encoded = schema::encode_binary(BINARY_BYTES).to_string();
        assert!(!audit.contains(&encoded));
    }

    #[test]
    fn injected_pam_gates_system_unlock() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let phrase = "pam-test passphrase 456";
        let fix = fixture(phrase);
        let file = fix._root.path().join("phrase.txt");
        std::fs::write(&file, format!("{phrase}\n")).unwrap();

        let system_action = || Action::Unlock {
            mode: UnlockMode::System,
            secret: Zeroizing::new("system-password".to_string()),
        };

        // No enrollment seal yet: refused before PAM is consulted.
        let mut session = DesktopSession::new();
        let unenrolled =
            dispatch_with_auth(&fix.dir, &mut session, system_action(), None, |_secret| {
                true
            });
        assert_eq!(unenrolled["status"], "error");
        assert_eq!(
            unenrolled["message"],
            "此凭证库未开启免交互解锁，请使用凭证库主口令。"
        );
        assert!(!session.is_unlocked());

        // Dummy seal file satisfies the enrollment check; the passphrase
        // itself comes from the env file via stored_passphrase.
        let seal_path = seal::path(&fix.dir).unwrap();
        std::fs::create_dir_all(seal_path.parent().unwrap()).unwrap();
        std::fs::write(&seal_path, b"dummy-seal").unwrap();

        unsafe {
            std::env::set_var("JINNANG_PASSPHRASE_FILE", &file);
        }
        let rejected =
            dispatch_with_auth(&fix.dir, &mut session, system_action(), None, |secret| {
                secret.as_str() == "other-password"
            });
        let accepted =
            dispatch_with_auth(&fix.dir, &mut session, system_action(), None, |secret| {
                secret.as_str() == "system-password"
            });
        let was_unlocked = session.is_unlocked();
        unsafe {
            std::env::remove_var("JINNANG_PASSPHRASE_FILE");
        }
        assert_eq!(rejected["status"], "error");
        assert_eq!(rejected["message"], "本机登录密码验证失败，请核对后重试。");
        assert_eq!(accepted, ok(json!({ "unlocked": true })));
        assert!(was_unlocked);
    }

    #[test]
    fn list_never_contains_ciphertext_values_and_reports_auth_state() {
        let fix = fixture(PHRASE);
        let mut session = DesktopSession::new();
        let before = dispatch(&fix.dir, &mut session, Action::List, None);
        assert_eq!(before["status"], "ok", "{before}");
        assert_eq!(before["data"]["auth"]["unlocked"], false);
        assert_eq!(before["data"]["auth"]["enrolled"], false);
        assert!(before["data"]["auth"]["system_auth_available"].is_boolean());
        assert!(
            before["data"]["auth"]["username"].is_string()
                || before["data"]["auth"]["username"].is_null()
        );
        for secret in ["new-test-token", "old-test-token", "deleted-token-value"] {
            assert!(!before.to_string().contains(secret));
        }
        assert!(
            !before
                .to_string()
                .contains(&schema::encode_binary(BINARY_BYTES).to_string())
        );

        assert_eq!(
            unlock_phrase(&fix.dir, &mut session, PHRASE)["status"],
            "ok"
        );
        let after = dispatch(&fix.dir, &mut session, Action::List, None);
        assert_eq!(after["data"]["auth"]["unlocked"], true);
        assert!(!after.to_string().contains("new-test-token"));
    }

    #[test]
    fn unlocked_session_is_reused_for_writes_and_lock_requires_passphrase_again() {
        let fix = fixture(PHRASE);
        let mut session = DesktopSession::new();
        assert_eq!(
            unlock_phrase(&fix.dir, &mut session, PHRASE)["status"],
            "ok"
        );
        let create = Action::Create {
            ty: EntryType::ApiToken,
            details: Details {
                reference: "jn://test/added".into(),
                labels: vec![],
                description: String::new(),
            },
            fields: fields(&[("token", "added-token")]),
            public: BTreeSet::new(),
        };
        let reply = dispatch(&fix.dir, &mut session, create, None);
        assert_eq!(reply["status"], "ok", "{reply}");

        let locked = dispatch(&fix.dir, &mut session, Action::Lock, None);
        assert_eq!(locked["status"], "ok");
        let create_again = Action::Create {
            ty: EntryType::ApiToken,
            details: Details {
                reference: "jn://test/added2".into(),
                labels: vec![],
                description: String::new(),
            },
            fields: fields(&[("token", "added-token-2")]),
            public: BTreeSet::new(),
        };
        let reply = dispatch(&fix.dir, &mut session, create_again, None);
        assert_eq!(reply["status"], "passphrase", "{reply}");
    }
}
