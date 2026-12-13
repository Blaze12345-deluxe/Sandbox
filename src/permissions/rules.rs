//! Resolution of configuration into an effective permission set.
//!
//! Precedence: CLI > trusted project > global > built-in defaults.

use std::path::PathBuf;

use anyhow::Result;

use crate::configuration::{self, GlobalConfig};
use crate::isolation::seccomp::SeccompProfile;
use crate::permissions::validation;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Access {
    #[serde(rename = "ro")]
    ReadOnly,
    #[serde(rename = "rw")]
    ReadWrite,
}

impl Access {
    pub fn is_writable(self) -> bool {
        matches!(self, Access::ReadWrite)
    }
}

/// Values provided directly on the command line. `None` means "not specified".
#[derive(Debug, Clone, Default)]
pub struct ResolveInput {
    pub workspace: PathBuf,
    pub read_only: Option<bool>,
    pub network: Option<bool>,
    pub allow_read: Vec<String>,
    pub allow_write: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub workspace: PathBuf,
    pub read_only: bool,
    pub network: bool,
    pub isolate_processes: bool,
    pub landlock: bool,
    pub seccomp: bool,
    pub seccomp_profile: SeccompProfile,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub deny: Vec<PathBuf>,
    pub env_allowlist: Vec<String>,
    pub tmp_enabled: bool,
    pub tmp_size_mb: u64,
    pub warnings: Vec<String>,
}

/// Load global and project configuration, validate it and merge it with CLI
/// overrides.
pub fn resolve(input: &ResolveInput) -> Result<EffectiveConfig> {
    let global = configuration::load_global()?;
    let workspace = validation::workspace(&input.workspace)?;
    let project_outcome = configuration::load_project(&workspace)?;

    let mut warnings = Vec::new();
    if project_outcome.ignored_untrusted {
        warnings.push(format!(
            "project configuration {} was found but is not trusted; it was ignored. \
             Run `sandbox trust {}` to review and trust it.",
            project_outcome
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            project_outcome
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ));
    }
    let project = project_outcome.config.clone().unwrap_or_default();

    let read_only = input.read_only.unwrap_or(global.defaults.read_only);

    let network = input
        .network
        .or(project.network.enabled)
        .unwrap_or(global.defaults.network);

    // Collect exception paths: global first, then project, then CLI.
    let mut read_requests: Vec<String> = global.filesystem.allow_read.clone();
    let mut write_requests: Vec<String> = global.filesystem.allow_write.clone();
    let mut deny_requests: Vec<String> = global.filesystem.deny.clone();
    read_requests.extend(project.filesystem.read);
    write_requests.extend(project.filesystem.write);
    deny_requests.extend(project.filesystem.deny);
    read_requests.extend(input.allow_read.clone());
    write_requests.extend(input.allow_write.clone());
    deny_requests.extend(input.deny.clone());

    let mut deny: Vec<PathBuf> = Vec::new();
    for entry in &deny_requests {
        let (path, exists) = validation::deny(&workspace, entry, &workspace)?;
        if !exists {
            warnings.push(format!("deny path {} does not exist", path.display()));
        }
        if !deny.contains(&path) {
            deny.push(path);
        }
    }

    let mut allow_read = Vec::new();
    let mut allow_write = Vec::new();
    for entry in &read_requests {
        let path = validation::exception(&workspace, entry, &workspace)?;
        if crate::permissions::denied_by(&path, &deny) {
            warnings.push(format!(
                "read exception {} is covered by a deny rule and will not be mounted",
                path.display()
            ));
            continue;
        }
        if !allow_read.contains(&path) {
            allow_read.push(path);
        }
    }
    for entry in &write_requests {
        let path = validation::exception(&workspace, entry, &workspace)?;
        if crate::permissions::denied_by(&path, &deny) {
            warnings.push(format!(
                "write exception {} is covered by a deny rule and will not be mounted",
                path.display()
            ));
            continue;
        }
        if !allow_write.contains(&path) {
            allow_write.push(path);
        }
    }
    // A path requested as both read-only and writable is writable.
    allow_read.retain(|p| !allow_write.contains(p));

    for warning in &warnings {
        tracing::warn!("{warning}");
    }

    Ok(EffectiveConfig {
        workspace,
        read_only,
        network,
        isolate_processes: global.defaults.isolate_processes,
        landlock: global.security.landlock,
        seccomp: global.security.seccomp,
        seccomp_profile: global.security.seccomp_profile,
        allow_read,
        allow_write,
        deny,
        env_allowlist: global.environment.allowlist.clone(),
        tmp_enabled: global.temporary.enabled,
        tmp_size_mb: global.temporary.size_limit_mb,
        warnings,
    })
}

/// Describe the effective configuration for `sandbox config show`.
pub fn describe(config: &GlobalConfig) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "defaults.network            = {}\n",
        config.defaults.network
    ));
    out.push_str(&format!(
        "defaults.read_only          = {}\n",
        config.defaults.read_only
    ));
    out.push_str(&format!(
        "defaults.isolate_processes  = {}\n",
        config.defaults.isolate_processes
    ));
    out.push_str(&format!(
        "security.bubblewrap         = {}\n",
        config.security.bubblewrap
    ));
    out.push_str(&format!(
        "security.landlock           = {}\n",
        config.security.landlock
    ));
    out.push_str(&format!(
        "security.seccomp            = {}\n",
        config.security.seccomp
    ));
    out.push_str(&format!(
        "security.seccomp_profile    = {}\n",
        config.security.seccomp_profile.as_str()
    ));
    out.push_str(&format!(
        "security.fail_closed        = {}\n",
        config.security.fail_closed
    ));
    out.push_str(&format!(
        "filesystem.system_runtime   = {}\n",
        config.filesystem.system_runtime
    ));
    out.push_str(&format!(
        "filesystem.allow_read       = {:?}\n",
        config.filesystem.allow_read
    ));
    out.push_str(&format!(
        "filesystem.allow_write      = {:?}\n",
        config.filesystem.allow_write
    ));
    out.push_str(&format!(
        "filesystem.deny             = {:?}\n",
        config.filesystem.deny
    ));
    out.push_str(&format!(
        "environment.allowlist       = {:?}\n",
        config.environment.allowlist
    ));
    out.push_str(&format!(
        "temporary.enabled           = {}\n",
        config.temporary.enabled
    ));
    out.push_str(&format!(
        "temporary.size_limit_mb     = {}\n",
        config.temporary.size_limit_mb
    ));
    out
}

/// Compute the environment passed into the sandbox.
pub fn sandbox_environment(
    effective: &EffectiveConfig,
    runtime_path: &str,
) -> std::collections::BTreeMap<String, String> {
    let mut env = std::collections::BTreeMap::new();
    for name in &effective.env_allowlist {
        if let Ok(value) = std::env::var(name) {
            if value.contains('\0') {
                tracing::warn!("dropping environment variable {name} with NUL byte");
                continue;
            }
            env.insert(name.clone(), value);
        }
    }
    env.insert("PATH".into(), runtime_path.to_string());
    env.insert("HOME".into(), "/workspace".into());
    env.insert("USER".into(), "sandbox".into());
    env.insert("LOGNAME".into(), "sandbox".into());
    env.insert("SHELL".into(), "/bin/sh".into());
    env.insert("TMPDIR".into(), "/tmp".into());
    env.insert("PWD".into(), "/workspace".into());
    env.entry("TERM".to_string())
        .or_insert_with(|| "xterm-256color".to_string());
    env
}
