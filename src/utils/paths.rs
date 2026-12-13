//! Path helpers: tilde expansion, canonicalisation and containment checks.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Result};

/// The user's home directory, taken from `HOME`.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Expand a leading `~` to the user's home directory.
pub fn expand_tilde(input: &str) -> PathBuf {
    if input == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    } else if let Some(rest) = input.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(input)
}

/// True when `child` is `ancestor` itself or lies below it.
///
/// Both paths must be absolute and normalised (no `..`, no `.`).
pub fn is_within(child: &Path, ancestor: &Path) -> bool {
    child.starts_with(ancestor)
}

/// Lexically normalise a path without touching the filesystem.
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Validate that a host path is usable as an isolation mount source.
///
/// Rejects the filesystem root, the user's home directory and any path that
/// contains the workspace. Allowing those would expose unrelated data.
pub fn validate_mount_source(path: &Path, workspace: &Path, what: &str) -> Result<()> {
    if path == Path::new("/") {
        bail!(
            "{what} {} would expose the whole host filesystem; refusing",
            path.display()
        );
    }
    if let Some(home) = home_dir() {
        if path == home {
            bail!(
                "{what} {} would expose your entire home directory; grant a narrower path instead",
                path.display()
            );
        }
    }
    if is_within(workspace, path) && path != workspace {
        bail!(
            "{what} {} contains the workspace {}; this would expose parent directories",
            path.display(),
            workspace.display()
        );
    }
    Ok(())
}

/// Bound the length of a path component used as an exception mount label.
pub fn sanitize_label(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        out.push_str("path");
    }
    if out == "." || out == ".." {
        out.push_str("path");
    }
    out.truncate(48);
    out
}

/// Render a path for humans, replacing the home directory with `~`.
pub fn pretty(path: &Path) -> String {
    if let Some(home) = home_dir() {
        if let Ok(rest) = path.strip_prefix(&home) {
            if rest.as_os_str().is_empty() {
                return "~".to_string();
            }
            return format!("~/{}", rest.display());
        }
    }
    path.display().to_string()
}
