//! The isolation plan.
//!
//! A plan is built and validated on the host before anything runs. It is the
//! single source of truth for the Bubblewrap argument list, the Landlock
//! ruleset, the inspection output and the integration tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::isolation::bubblewrap;
use crate::isolation::landlock;
use crate::isolation::seccomp::{self, SeccompProfile};
use crate::permissions::exceptions;
use crate::permissions::{Access, EffectiveConfig};
use crate::runtime::RuntimeLayout;

pub const WORKSPACE_MOUNT: &str = "/workspace";
pub const ALLOWED_ROOT: &str = "/allowed";
pub const SANDBOX_BINARY_MOUNT: &str = "/run/sandbox/sandbox";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LandlockRule {
    pub path: String,
    pub access: Access,
}

/// Data handed to the in-sandbox supervisor (`sandbox __inner`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InnerPlan {
    pub landlock: bool,
    pub seccomp: bool,
    pub seccomp_profile: SeccompProfile,
    pub rules: Vec<LandlockRule>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKind {
    Runtime,
    Workspace,
    Exception,
}

#[derive(Debug, Clone)]
pub struct Mount {
    pub host: PathBuf,
    pub dest: String,
    pub access: Access,
    pub kind: MountKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyMethod {
    /// The path is not reachable at all; nothing to mount.
    Hidden,
    /// A private empty directory is mounted over the path.
    EmptyDir,
    /// `/dev/null` is mounted over the path.
    NullDevice,
}

#[derive(Debug, Clone)]
pub struct DenyPlan {
    pub host: PathBuf,
    pub dest: Option<String>,
    pub method: DenyMethod,
}

#[derive(Debug, Clone)]
pub struct SandboxPlan {
    pub workspace_host: PathBuf,
    pub workspace_read_only: bool,
    pub mounts: Vec<Mount>,
    pub symlinks: Vec<crate::runtime::RuntimeSymlink>,
    pub denies: Vec<DenyPlan>,
    pub network: bool,
    pub isolate_processes: bool,
    pub env: BTreeMap<String, String>,
    pub command_display: String,
    pub inner: InnerPlan,
    pub bwrap: PathBuf,
    pub bwrap_version: String,
    pub landlock: bool,
    pub landlock_abi: Option<u32>,
    pub seccomp: bool,
    pub seccomp_profile: SeccompProfile,
    pub tmp_enabled: bool,
    pub tmp_size_mb: u64,
    pub warnings: Vec<String>,
}

/// Result of resolving the target executable.
struct ResolvedCommand {
    sandbox: String,
    argv: Vec<String>,
}

/// Build and validate the complete isolation plan.
pub fn build(
    effective: &EffectiveConfig,
    runtime: &RuntimeLayout,
    argv: &[String],
) -> Result<SandboxPlan> {
    if argv.is_empty() {
        bail!("no command given; usage: sandbox [OPTIONS] COMMAND [ARGS...]");
    }

    if effective.landlock {
        // Fail early with a clear message instead of launching an unconfined
        // process if the kernel has no Landlock support.
        landlock::abi_version().context(
            "Landlock is enabled in the configuration but not available; refusing to launch \
             (set security.landlock = false only if you accept the reduced protection)",
        )?;
    }

    if effective.seccomp {
        // Fail early with a clear message instead of launching an unfiltered
        // process if the kernel cannot enforce seccomp.
        seccomp::check_available().context(
            "seccomp is enabled in the configuration but not available; refusing to launch \
             (set security.seccomp = false only if you accept the reduced protection)",
        )?;
    }

    let bwrap = bubblewrap::locate()?;
    let bwrap_version = bubblewrap::version(&bwrap).unwrap_or_else(|| "unknown".into());

    let exceptions = exceptions::plan(effective);

    let mut mounts = Vec::new();
    for bind in &runtime.binds {
        let host = bind
            .host
            .canonicalize()
            .unwrap_or_else(|_| bind.host.clone());
        mounts.push(Mount {
            host,
            dest: bind.dest.clone(),
            access: Access::ReadOnly,
            kind: MountKind::Runtime,
        });
    }

    for exception in &exceptions {
        mounts.push(Mount {
            host: exception.host.clone(),
            dest: exception.sandbox_path.clone(),
            access: exception.access,
            kind: MountKind::Exception,
        });
    }

    mounts.push(Mount {
        host: effective.workspace.clone(),
        dest: WORKSPACE_MOUNT.to_string(),
        access: if effective.read_only {
            Access::ReadOnly
        } else {
            Access::ReadWrite
        },
        kind: MountKind::Workspace,
    });

    let resolved = resolve_command(&argv[0], &argv[1..], &mounts, effective)?;

    for deny in &effective.deny {
        if let Some((dest, _)) = map_to_sandbox(deny, &mounts) {
            if dest == WORKSPACE_MOUNT {
                bail!(
                    "deny rule {} would hide the workspace mount",
                    deny.display()
                );
            }
        }
    }

    // Deny overlays are applied last, after every bind, so they win over
    // workspace and exception mounts.
    let mut denies = Vec::new();
    for deny in &effective.deny {
        match map_to_sandbox(deny, &mounts) {
            None => denies.push(DenyPlan {
                host: deny.clone(),
                dest: None,
                method: DenyMethod::Hidden,
            }),
            Some((dest, _)) => {
                let is_dir = std::fs::metadata(deny).map(|m| m.is_dir()).unwrap_or(true);
                denies.push(DenyPlan {
                    host: deny.clone(),
                    dest: Some(dest),
                    method: if is_dir {
                        DenyMethod::EmptyDir
                    } else {
                        DenyMethod::NullDevice
                    },
                });
            }
        }
    }

    let env = crate::permissions::rules::sandbox_environment(effective, &runtime.path_env);

    let landlock_rules = build_landlock_rules(&mounts, effective, &resolved.sandbox);
    let inner = InnerPlan {
        landlock: effective.landlock,
        seccomp: effective.seccomp,
        seccomp_profile: effective.seccomp_profile,
        rules: landlock_rules,
        command: resolved.argv.clone(),
    };

    Ok(SandboxPlan {
        workspace_host: effective.workspace.clone(),
        workspace_read_only: effective.read_only,
        mounts,
        symlinks: runtime.symlinks.clone(),
        denies,
        network: effective.network,
        isolate_processes: effective.isolate_processes,
        env,
        command_display: shell_join(argv),
        inner,
        bwrap,
        bwrap_version,
        landlock: effective.landlock,
        landlock_abi: if effective.landlock {
            landlock::abi_version().ok()
        } else {
            None
        },
        seccomp: effective.seccomp,
        seccomp_profile: effective.seccomp_profile,
        tmp_enabled: effective.tmp_enabled,
        tmp_size_mb: effective.tmp_size_mb,
        warnings: effective.warnings.clone(),
    })
}

/// Map a host path into the sandbox using the most specific mount.
fn map_to_sandbox(host: &Path, mounts: &[Mount]) -> Option<(String, Access)> {
    let mut best: Option<(usize, String, Access)> = None;
    for mount in mounts {
        if let Ok(rel) = host.strip_prefix(&mount.host) {
            let depth = mount.host.components().count();
            if best.as_ref().map(|b| depth > b.0).unwrap_or(true) {
                let mut mapped = PathBuf::from(&mount.dest);
                if !rel.as_os_str().is_empty() {
                    mapped.push(rel);
                }
                best = Some((depth, mapped.to_string_lossy().into_owned(), mount.access));
            }
        }
    }
    best.map(|(_, dest, access)| (dest, access))
}

/// Find the target executable on the host and map it into the sandbox.
fn resolve_command(
    program: &str,
    rest: &[String],
    mounts: &[Mount],
    effective: &EffectiveConfig,
) -> Result<ResolvedCommand> {
    let mut tried_unmapped: Vec<PathBuf> = Vec::new();
    let mut candidates: Vec<PathBuf> = Vec::new();

    let direct = Path::new(program);
    if program.contains('/') {
        let absolute = if direct.is_absolute() {
            direct.to_path_buf()
        } else {
            effective.workspace.join(direct)
        };
        candidates.push(absolute);
    } else if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(program);
            if is_executable_file(&candidate) {
                candidates.push(candidate);
            }
        }
    }

    for candidate in candidates {
        let Ok(canonical) = candidate.canonicalize() else {
            continue;
        };
        if !is_executable_file(&canonical) {
            continue;
        }
        if crate::permissions::denied_by(&canonical, &effective.deny) {
            bail!(
                "target executable {} is covered by a deny rule",
                canonical.display()
            );
        }
        match map_to_sandbox(&canonical, mounts) {
            Some((sandbox, _)) => {
                let mut argv = vec![sandbox];
                argv.extend(rest.iter().cloned());
                return Ok(ResolvedCommand {
                    sandbox: argv[0].clone(),
                    argv,
                });
            }
            None => tried_unmapped.push(canonical),
        }
    }

    if tried_unmapped.is_empty() {
        bail!(
            "command `{program}` was not found. If it is installed under your home directory, \
             grant access explicitly, for example:\n  \
             sandbox --allow-read ~/.local/share/<program> --allow-read ~/.local/bin {program}"
        );
    }

    let path = &tried_unmapped[0];
    let suggestion = path
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/".into());
    bail!(
        "command `{program}` resolves to {} which is not visible inside the sandbox.\n\
         The sandbox does not mount your home directory. Grant the narrowest directory that \
         contains the executable:\n  \
         sandbox --allow-read {} {program}",
        path.display(),
        suggestion
    );
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// Build the Landlock allow-list. Everything that is not listed here becomes
/// inaccessible, independently of what Bubblewrap mounted.
fn build_landlock_rules(
    mounts: &[Mount],
    effective: &EffectiveConfig,
    _target: &str,
) -> Vec<LandlockRule> {
    let mut rules: BTreeMap<String, Access> = BTreeMap::new();

    for mount in mounts {
        add_rule(&mut rules, mount.dest.clone(), mount.access);
    }

    // Runtime and private paths created by Bubblewrap.
    add_rule(&mut rules, "/".into(), Access::ReadOnly);
    add_rule(&mut rules, "/proc".into(), Access::ReadOnly);
    add_rule(&mut rules, "/dev".into(), Access::ReadWrite);
    add_rule(&mut rules, "/dev/shm".into(), Access::ReadWrite);
    if effective.tmp_enabled {
        add_rule(&mut rules, "/tmp".into(), Access::ReadWrite);
        add_rule(&mut rules, "/var/tmp".into(), Access::ReadWrite);
    }
    add_rule(&mut rules, "/run".into(), Access::ReadWrite);

    rules
        .into_iter()
        .map(|(path, access)| LandlockRule { path, access })
        .collect()
}

fn add_rule(rules: &mut BTreeMap<String, Access>, path: String, access: Access) {
    match rules.get(&path) {
        Some(Access::ReadWrite) => {}
        Some(Access::ReadOnly) if access.is_writable() => {
            rules.insert(path, Access::ReadWrite);
        }
        Some(_) => {}
        None => {
            rules.insert(path, access);
        }
    }
}

fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || "-_./:+=@".contains(c)))
            {
                format!("'{}'", arg.replace('\'', "'\\''"))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Human-readable description of a deny method.
pub fn deny_method_label(method: DenyMethod) -> &'static str {
    match method {
        DenyMethod::Hidden => "hidden (not mounted)",
        DenyMethod::EmptyDir => "blocked (empty read-only directory)",
        DenyMethod::NullDevice => "blocked (replaced with /dev/null)",
    }
}

/// Verify that the workspace is not its own parent mount, i.e. only the
/// selected directory is exposed.
pub fn assert_workspace_isolated(plan: &SandboxPlan) -> Result<()> {
    let parent = plan
        .workspace_host
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    if plan.mounts.iter().any(|m| m.host == parent) {
        bail!(
            "internal error: parent directory {} of the workspace is mounted",
            parent.display()
        );
    }
    Ok(())
}
