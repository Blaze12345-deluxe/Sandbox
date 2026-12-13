//! Project configuration (`<workspace>/.sandbox.toml`).
//!
//! This file arrives with the repository, so it is treated as untrusted input
//! and applied only after an explicit `sandbox trust`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const PROJECT_FILE: &str = ".sandbox.toml";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    pub network: NetworkSection,
    pub filesystem: ProjectFilesystem,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkSection {
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectFilesystem {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub deny: Vec<String>,
}

impl ProjectConfig {
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).context("TOML parse error")?;
        Ok(config)
    }
}
