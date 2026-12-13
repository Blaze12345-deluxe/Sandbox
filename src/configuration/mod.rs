//! Configuration loading and precedence.
//!
//! Precedence, strongest first:
//!   1. CLI flags
//!   2. Trusted project configuration (`<workspace>/.sandbox.toml`)
//!   3. Global configuration (`$XDG_CONFIG_HOME/sandbox/config.toml`)
//!   4. Built-in defaults
//!
//! Project configuration is untrusted input. It is ignored unless the user
//! has explicitly trusted its current contents, so a malicious repository
//! cannot widen access by shipping a `.sandbox.toml`.

pub mod global;
pub mod project;
pub mod trust;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::utils::paths;

pub use global::GlobalConfig;
pub use project::ProjectConfig;

/// Result of looking for project configuration.
pub struct ProjectOutcome {
    pub path: Option<PathBuf>,
    pub config: Option<ProjectConfig>,
    /// Set when a project file exists but was not trusted (and was ignored).
    pub ignored_untrusted: bool,
}

/// Location of the global configuration file.
pub fn global_config_path() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let xdg = PathBuf::from(xdg);
        if xdg.is_absolute() {
            return xdg.join("sandbox").join("config.toml");
        }
    }
    paths::home_dir()
        .unwrap_or_else(|| PathBuf::from("/nonexistent"))
        .join(".config")
        .join("sandbox")
        .join("config.toml")
}

/// Load the global configuration. A missing file means defaults; a malformed
/// file is a hard error (fail-closed, never silently ignored).
pub fn load_global() -> Result<GlobalConfig> {
    let path = global_config_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => GlobalConfig::parse(&text)
            .with_context(|| format!("invalid configuration at {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(GlobalConfig::default()),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Discover and, when trusted, parse the project configuration.
pub fn load_project(workspace: &Path) -> Result<ProjectOutcome> {
    let path = workspace.join(project::PROJECT_FILE);
    if !path.exists() {
        return Ok(ProjectOutcome {
            path: None,
            config: None,
            ignored_untrusted: false,
        });
    }

    let bytes = std::fs::read(&path)
        .with_context(|| format!("cannot read project configuration {}", path.display()))?;
    let trusted = trust::is_trusted(&path, &bytes)?;

    if !trusted {
        // Untrusted project configuration is never parsed or applied, so a
        // malicious file cannot influence the sandbox at all.
        return Ok(ProjectOutcome {
            path: Some(path),
            config: None,
            ignored_untrusted: true,
        });
    }

    let text = String::from_utf8(bytes)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    let config = ProjectConfig::parse(&text)
        .with_context(|| format!("invalid project configuration at {}", path.display()))?;
    Ok(ProjectOutcome {
        path: Some(path),
        config: Some(config),
        ignored_untrusted: false,
    })
}

/// Validate a TOML file without launching anything.
pub fn validate_file(path: &Path) -> Result<()> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if file_name == project::PROJECT_FILE {
        ProjectConfig::parse(&text)?;
    } else {
        GlobalConfig::parse(&text)?;
    }
    Ok(())
}
