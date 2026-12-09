use std::collections::BTreeSet;
use std::path::Path;

use age::secrecy::SecretString;
use anyhow::{Result, ensure};
use clap::ValueEnum;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use jinnang::crypto::KeyMaterial;
use jinnang::input;
use jinnang::refs::{EntryRef, Reference, valid_field_name};
use jinnang::schema::{self, EntryType, Fields};
use jinnang::selector::{self, Labels};
use jinnang::store::{EntryRecord, Vault, VaultBusy, check_description};

#[derive(Deserialize)]
pub struct Message {
    pub id: u32,
    #[serde(flatten)]
    pub action: Action,
    pub passphrase: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    List,
    Copy {
        reference: String,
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

pub fn dispatch(dir: &Path, action: Action, passphrase: Option<Zeroizing<String>>) -> Value {
    match Vault::is_initialized(dir) {
        Ok(true) => {}
        Ok(false) => return json!({ "status": "uninitialized" }),
        Err(_) => return error("无法访问凭证库。请检查凭证库的位置和访问权限。"),
    }
    let write = !matches!(action, Action::List);
    let unlock = if write {
        Some(match passphrase {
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
        })
    } else {
        None
    };
    let mut vault = match Vault::open(dir, write) {
        Ok(vault) => vault,
        Err(err) if err.is::<VaultBusy>() => {
            return error("凭证库正在被其他操作使用。请在该操作结束后重试。");
        }
        Err(_) => {
            return error("无法验证或打开凭证库。请在终端运行 jinnang verify 检查凭证库。");
        }
    };
    let Some((passphrase, manual)) = unlock else {
        return list(&vault);
    };
    let Ok(keys) = vault.unlock(&passphrase) else {
        let message = if manual {
            "无法用此主口令解锁，请核对后重试。"
        } else {
            "无法自动解锁凭证库，请输入主口令。"
        };
        return json!({ "status": "passphrase", "message": message });
    };
    drop(passphrase);
    if !matches!(action, Action::Purge { .. }) {
        super::super::purge_expired(&mut vault, &keys);
    }

    match apply(&mut vault, &keys, action) {
        Ok(data) => ok(data),
        Err(err) => error(&err.to_string()),
    }
}

fn list(vault: &Vault) -> Value {
    let mut entries: Vec<_> = vault.entries().collect();
    entries.sort_by(|a, b| a.entry_ref.cmp(&b.entry_ref));
    let deleted: Vec<_> = vault
        .deleted()
        .into_iter()
        .map(|entry| {
            let mut data = super::super::entry_json(entry);
            data["purge_after"] = json!(super::super::purge_after_str(entry));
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
    ok(json!({
        "entries": entries.into_iter().map(super::super::entry_json).collect::<Vec<_>>(),
        "deleted": deleted,
        "types": types,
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
        Action::List | Action::Copy { .. } => anyhow::bail!("此操作无法修改凭证。"),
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
        audit_failed |= super::super::audit_delete(vault, event, entry).is_err();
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
    let warning = super::super::audit_delete(vault, event, entry)
        .err()
        .map(|_| "凭证已更新，但使用记录未能写入。");
    json!({ "id": id, "warning": warning })
}

#[cfg(test)]
mod tests {

    use super::*;

    fn target_from(value: &Value) -> Target {
        serde_json::from_value(json!({
            "id": value["id"],
            "reference": value["ref"],
            "version": value["version"],
            "updated_at": value["updated_at"],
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
        let target = |entry: &EntryRecord| target_from(&super::super::super::entry_json(entry));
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
        let reply = dispatch(&dir, create(), Some("wrong".to_owned().into()));
        assert_eq!(reply["status"], "passphrase");
        assert!(
            Vault::open(&dir, false)
                .unwrap()
                .pending()
                .unwrap()
                .is_empty()
        );
        let reply = dispatch(&dir, create(), Some(phrase.to_owned().into()));
        assert_eq!(reply["status"], "ok", "{reply}");
        let list = dispatch(&dir, Action::List, None);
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
            rotate(target_from(item)),
            Some(phrase.to_owned().into()),
        );
        assert_eq!(reply["status"], "ok", "{reply}");
        let reply = dispatch(
            &dir,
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
}
