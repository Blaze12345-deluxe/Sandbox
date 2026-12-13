//! Exception mapping.
//!
//! Exceptions are mounted under stable, clearly named locations below
//! `/allowed`, never at their original host paths. A host path is only
//! exposed at the leaf that the user named, not at any parent directory.

use std::collections::HashSet;
use std::path::PathBuf;

use crate::permissions::{Access, EffectiveConfig};
use crate::utils::paths;

/// A host directory (or file) exposed inside the sandbox.
#[derive(Debug, Clone)]
pub struct Exception {
    pub host: PathBuf,
    pub sandbox_path: String,
    pub access: Access,
}

/// Build the exception list for a resolved configuration.
///
/// Naming is deterministic: the last path component is used, and collisions
/// get a numeric suffix. Write access wins over read access for the same path.
pub fn plan(effective: &EffectiveConfig) -> Vec<Exception> {
    let mut merged: Vec<(PathBuf, Access)> = Vec::new();
    for path in &effective.allow_read {
        merged.push((path.clone(), Access::ReadOnly));
    }
    for path in &effective.allow_write {
        match merged.iter_mut().find(|(existing, _)| existing == path) {
            Some((_, access)) => *access = Access::ReadWrite,
            None => merged.push((path.clone(), Access::ReadWrite)),
        }
    }

    merged.sort_by(|a, b| a.0.cmp(&b.0));
    merged.dedup_by(|a, b| a.0 == b.0);

    let mut used: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (host, access) in merged {
        let base = host
            .file_name()
            .and_then(|n| n.to_str())
            .map(paths::sanitize_label)
            .unwrap_or_else(|| "path".to_string());
        let mut label = base.clone();
        let mut counter = 2;
        while !used.insert(label.clone()) {
            label = format!("{base}-{counter}");
            counter += 1;
        }
        out.push(Exception {
            sandbox_path: format!("/allowed/{label}"),
            host,
            access,
        });
    }
    out
}
