//! Permission and path validation.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::utils::paths;

/// Validate and canonicalise a workspace directory.
pub fn workspace(input: &Path) -> Result<PathBuf> {
    let canonical = input
        .canonicalize()
        .with_context(|| format!("workspace {} does not exist", input.display()))?;
    if !canonical.is_dir() {
        bail!("workspace {} is not a directory", canonical.display());
    }
    if canonical == Path::new("/") {
        bail!("workspace cannot be /: that would expose the whole host filesystem");
    }
    if let Some(home) = paths::home_dir() {
        if canonical == home {
            tracing::warn!(
                "workspace is your home directory; every item below it becomes writable inside the sandbox"
            );
        }
    }
    Ok(canonical)
}

/// Validate an exception path and return an absolute canonical path.
pub fn exception(base: &Path, input: &str, workspace: &Path) -> Result<PathBuf> {
    let expanded = paths::expand_tilde(input);
    let absolute = if expanded.is_absolute() {
        paths::normalize(&expanded)
    } else {
        paths::normalize(&base.join(&expanded))
    };
    let canonical = absolute
        .canonicalize()
        .with_context(|| format!("exception path {} does not exist", absolute.display()))?;
    paths::validate_mount_source(&canonical, workspace, "exception path")?;
    if canonical == workspace {
        // Harmless but redundant: the workspace is already accessible.
        return Ok(canonical);
    }
    Ok(canonical)
}

/// Validate a deny path. Non-existent paths are accepted (they are invisible
/// anyway) but returned normalised and canonicalised when possible.
pub fn deny(base: &Path, input: &str, workspace: &Path) -> Result<(PathBuf, bool)> {
    let expanded = paths::expand_tilde(input);
    let absolute = if expanded.is_absolute() {
        paths::normalize(&expanded)
    } else {
        paths::normalize(&base.join(&expanded))
    };
    let (canonical, exists) = match absolute.canonicalize() {
        Ok(path) => (path, true),
        Err(_) => (absolute, false),
    };
    if canonical == workspace || workspace.starts_with(&canonical) {
        bail!(
            "deny path {} contains the workspace {}; the workspace must stay accessible",
            canonical.display(),
            workspace.display()
        );
    }
    if canonical == Path::new("/") {
        bail!("deny path / would deny every runtime resource");
    }
    if canonical == Path::new("/usr") || Path::new("/usr").starts_with(&canonical) {
        bail!(
            "deny path {} would hide the system runtime",
            canonical.display()
        );
    }
    Ok((canonical, exists))
}
