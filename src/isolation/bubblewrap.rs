//! Bubblewrap backend.
//!
//! Bubblewrap builds the mount, process, IPC, UTS and network namespaces, and
//! constructs the filesystem from nothing. It is the first of two filesystem
//! layers; Landlock is applied afterwards inside the namespace.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::isolation::plan::{DenyMethod, SandboxPlan, SANDBOX_BINARY_MOUNT};

/// Locate the `bwrap` executable.
///
/// `SANDBOX_BWRAP` can point at a specific Bubblewrap binary (for example a
/// locally built one). An invalid override is an error, never a fallback.
pub fn locate() -> Result<PathBuf> {
    if let Some(override_path) = std::env::var_os("SANDBOX_BWRAP") {
        let path = PathBuf::from(override_path);
        if path.is_file() {
            return Ok(path);
        }
        bail!(
            "SANDBOX_BWRAP points at {}, which is not an executable file",
            path.display()
        );
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    for candidate in ["/usr/bin/bwrap", "/usr/local/bin/bwrap", "/bin/bwrap"] {
        if Path::new(candidate).is_file() {
            return Ok(PathBuf::from(candidate));
        }
    }
    bail!(
        "Bubblewrap (bwrap) is required but was not found.\n\
         Install it with your package manager (for example `sudo dnf install bubblewrap` or \
         `sudo apt install bubblewrap`). The sandbox never falls back to running without it."
    )
}

/// Report the installed Bubblewrap version, if it can be queried.
pub fn version(bwrap: &Path) -> Option<String> {
    let output = Command::new(bwrap).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Build the full Bubblewrap argument list.
///
/// The root filesystem is created from scratch: there is no bind of `/`, no
/// bind of the home directory, and the workspace is the only host directory
/// exposed read-write by default.
pub fn build_args(plan: &SandboxPlan) -> Result<Vec<OsString>> {
    let mut args: Vec<OsString> = Vec::new();
    macro_rules! push {
        ($($arg:expr),+ $(,)?) => {
            $( args.push(OsString::from($arg)); )+
        };
    }

    // Namespaces and lifetime.
    push!(
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try"
    );
    if plan.isolate_processes {
        push!("--unshare-pid");
    }
    if !plan.network {
        push!("--unshare-net");
    }
    push!("--cap-drop", "ALL", "--hostname", "sandbox");

    // Environment: start empty, then add only the allow-listed variables.
    push!("--clearenv");
    for (key, value) in &plan.env {
        push!("--setenv", key, value);
    }
    let inner_json = serde_json::to_string(&plan.inner).context("cannot serialise inner plan")?;
    push!("--setenv", "SANDBOX_INNER_PLAN", inner_json);

    // Read-only runtime.
    for link in &plan.symlinks {
        push!("--symlink", &link.target, &link.dest);
    }
    for mount in &plan.mounts {
        if mount.access.is_writable() {
            push!("--bind");
        } else {
            push!("--ro-bind");
        }
        push!(mount.host.clone().into_os_string(), &mount.dest);
    }

    // Private /proc, /dev, /tmp, /run.
    push!("--proc", "/proc", "--dev", "/dev");
    push!("--tmpfs", "/dev/shm");
    push!("--tmpfs", "/run");
    push!("--dir", "/var");
    if plan.tmp_enabled {
        // Size limit is enforced by the kernel on the private tmpfs.
        let bytes = plan.tmp_size_mb.saturating_mul(1024 * 1024);
        push!("--size", bytes.to_string(), "--tmpfs", "/tmp");
        push!("--size", bytes.to_string(), "--tmpfs", "/var/tmp");
    } else {
        push!("--dir", "/tmp", "--dir", "/var/tmp");
    }

    // The supervisor binary (this executable) is bound read-only so it can
    // apply Landlock inside the namespace and then exec the target.
    push!("--dir", "/run/sandbox");
    let exe = std::env::current_exe()
        .context("cannot determine the sandbox executable path")?
        .canonicalize()
        .context("cannot resolve the sandbox executable path")?;
    if !exe.is_file() {
        bail!("sandbox executable {} is not a file", exe.display());
    }
    push!("--ro-bind", exe.into_os_string(), SANDBOX_BINARY_MOUNT);

    // Deny overlays run last so they win over the workspace and exceptions.
    for deny in &plan.denies {
        let Some(dest) = &deny.dest else {
            continue;
        };
        match deny.method {
            DenyMethod::Hidden => {}
            DenyMethod::EmptyDir => {
                push!("--tmpfs", dest, "--remount-ro", dest);
            }
            DenyMethod::NullDevice => {
                push!("--ro-bind", "/dev/null", dest);
            }
        }
    }

    push!("--chdir", "/workspace", SANDBOX_BINARY_MOUNT, "__inner");

    Ok(args)
}
