//! Permission model: workspace access, explicit exceptions and deny rules.

pub mod exceptions;
pub mod rules;
pub mod validation;

pub use rules::{Access, EffectiveConfig, ResolveInput};

/// Validate a set of exception paths against deny rules.
pub fn denied_by(path: &std::path::Path, denies: &[std::path::PathBuf]) -> bool {
    denies.iter().any(|d| path == d || path.starts_with(d))
}
