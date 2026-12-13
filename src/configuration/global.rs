//! Global configuration (`~/.config/sandbox/config.toml`).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::isolation::seccomp::SeccompProfile;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalConfig {
    pub defaults: Defaults,
    pub security: SecurityConfig,
    pub filesystem: FilesystemConfig,
    pub environment: EnvironmentConfig,
    pub temporary: TemporaryConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Defaults {
    pub network: bool,
    pub read_only: bool,
    pub isolate_processes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Use Bubblewrap for mounts and namespaces. Disabling it leaves the
    /// process with no filesystem isolation, so it is rejected.
    pub bubblewrap: bool,
    /// Apply Landlock after Bubblewrap has built the filesystem view.
    pub landlock: bool,
    /// Install a seccomp syscall filter in the sandbox supervisor.
    pub seccomp: bool,
    /// Which syscall denylist to apply: `default` or `strict`.
    pub seccomp_profile: SeccompProfile,
    /// Refuse to launch when a requested mechanism is unavailable.
    pub fail_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemConfig {
    pub system_runtime: bool,
    pub allow_read: Vec<String>,
    pub allow_write: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnvironmentConfig {
    /// Host environment variables passed into the sandbox. Anything else is
    /// dropped, so tokens and sockets are not inherited implicitly.
    pub allowlist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemporaryConfig {
    pub enabled: bool,
    pub size_limit_mb: u64,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            network: true,
            read_only: false,
            isolate_processes: true,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            bubblewrap: true,
            landlock: true,
            seccomp: true,
            seccomp_profile: SeccompProfile::Default,
            fail_closed: true,
        }
    }
}

impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            system_runtime: true,
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            deny: Vec::new(),
        }
    }
}

impl Default for EnvironmentConfig {
    fn default() -> Self {
        Self {
            allowlist: vec![
                "TERM".into(),
                "LANG".into(),
                "LC_ALL".into(),
                "LC_CTYPE".into(),
                "COLORTERM".into(),
            ],
        }
    }
}

impl Default for TemporaryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            size_limit_mb: 512,
        }
    }
}

impl GlobalConfig {
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).context("TOML parse error")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.security.fail_closed {
            bail!(
                "security.fail_closed = false is not supported: sandbox never continues without isolation"
            );
        }
        if !self.security.bubblewrap {
            bail!(
                "security.bubblewrap = false is not supported: Bubblewrap is the only filesystem and namespace backend"
            );
        }
        if !self.defaults.isolate_processes {
            tracing::warn!(
                "isolate_processes = false exposes the host process list through /proc; isolation is weaker"
            );
        }
        Ok(())
    }
}
