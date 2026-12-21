//! Jinnang: a local credential vault for AI agents.

pub mod crypto;
#[cfg(all(feature = "desktop", target_os = "linux"))]
pub mod desktop;
pub mod desktop_entry;
pub mod desktop_vault;
pub mod generate;
pub mod input;
pub mod refs;
pub mod run;
pub mod schema;
pub mod seal;
pub mod selector;
pub mod store;

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde_json::json;

use crate::crypto::KeyMaterial;
use crate::store::{EntryRecord, Vault};

/// Process hardening: no core dumps, not ptrace-able by same-UID processes,
/// private file creation.
pub fn harden_process() {
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit, umask,
    };
    let _ = setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    );
    let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    umask(rustix::fs::Mode::from_raw_mode(0o077));
}

pub fn vault_dir(cli: &Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = cli {
        return Ok(p.clone());
    }
    if let Some(p) = std::env::var_os("JINNANG_VAULT") {
        return Ok(PathBuf::from(p));
    }
    if let Some(p) = std::env::var_os("XDG_DATA_HOME") {
        return Ok(PathBuf::from(p).join("jinnang/vault"));
    }
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".local/share/jinnang/vault"))
}

pub fn entry_json(e: &EntryRecord) -> serde_json::Value {
    json!({
        "ref": e.entry_ref.to_string(),
        "id": e.id,
        "type": e.ty,
        "labels": e.labels,
        "description": e.description,
        "version": e.current,
        "updated_at": e.updated_at,
        "public": e.public,
        "secret_fields": e.secret_fields,
        "binary_fields": e.binary_fields,
        "versions": e.versions.iter().map(|v| v.version).collect::<Vec<_>>(),
    })
}

pub fn purge_after_str(e: &EntryRecord) -> String {
    store::purge_after(e)
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "unknown".into())
}

pub fn audit_delete(vault: &Vault, event: &str, e: &EntryRecord) -> Result<()> {
    vault.audit(json!({
        "event": event, "ref": e.entry_ref.to_string(), "entry_id": e.id,
        "versions": e.versions.iter().map(|v| v.version).collect::<Vec<_>>(),
        "caller": store::submitter(), "session": run::session_hints(),
    }))
}

/// Housekeeping: a failure is reported but never blocks the write that triggered it.
pub fn purge_expired(vault: &mut Vault, keys: &KeyMaterial) {
    match vault.purge_expired(keys, time::OffsetDateTime::now_utc()) {
        Ok(purged) => {
            for error in &purged.cleanup_errors {
                eprintln!("jinnang: warning: purging expired trash failed: {error:#}");
            }
            for r in &purged.entries {
                if let Err(e) = audit_delete(vault, "trash.expire", r) {
                    eprintln!("jinnang: warning: {e:#}");
                }
                eprintln!(
                    "purged {} ({}) from the trash: deleted more than 7 days ago",
                    r.entry_ref, r.id
                );
            }
        }
        Err(e) => eprintln!("jinnang: warning: purging expired trash failed: {e:#}"),
    }
}
