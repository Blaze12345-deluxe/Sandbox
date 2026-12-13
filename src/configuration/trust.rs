//! Trust store for project configuration.
//!
//! Trust is bound to the exact file contents via SHA-256. Editing the file
//! invalidates trust, so a repository cannot change permissions after the
//! user approved them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::configuration::global_config_path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustStore {
    /// Keyed by the absolute path of the project configuration file.
    #[serde(default)]
    pub projects: BTreeMap<String, TrustedEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedEntry {
    pub sha256: String,
    pub trusted_at: String,
}

pub fn trust_store_path() -> PathBuf {
    global_config_path()
        .parent()
        .map(|p| p.join("trusted.toml"))
        .unwrap_or_else(|| PathBuf::from("trusted.toml"))
}

pub fn hash(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn load_store() -> Result<TrustStore> {
    let path = trust_store_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text)
            .with_context(|| format!("invalid trust store at {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(TrustStore::default()),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn save_store(store: &TrustStore) -> Result<()> {
    let path = trust_store_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let text = toml::to_string_pretty(store).context("cannot serialise trust store")?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

/// True when the given project configuration file is trusted with exactly
/// these contents.
pub fn is_trusted(path: &Path, bytes: &[u8]) -> Result<bool> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", path.display()))?;
    let store = load_store()?;
    let Some(entry) = store.projects.get(&canonical.to_string_lossy().to_string()) else {
        return Ok(false);
    };
    Ok(entry.sha256 == hash(bytes))
}

/// Record trust for the current contents of a project configuration file.
pub fn trust_file(path: &Path) -> Result<()> {
    if path.file_name().and_then(|n| n.to_str())
        != Some(crate::configuration::project::PROJECT_FILE)
    {
        bail!(
            "{} is not a {} file; only project configuration can be trusted",
            path.display(),
            crate::configuration::project::PROJECT_FILE
        );
    }
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let canonical = path
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", path.display()))?;
    let mut store = load_store()?;
    store.projects.insert(
        canonical.to_string_lossy().to_string(),
        TrustedEntry {
            sha256: hash(&bytes),
            trusted_at: now_rfc3339(),
        },
    );
    save_store(&store)
}

fn now_rfc3339() -> String {
    // Seconds since the epoch; avoids a date-time dependency for a harmless
    // informational field.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}
