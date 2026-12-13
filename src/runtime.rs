//! Runtime discovery.
//!
//! Builds a minimal read-only Linux runtime from host paths that are common
//! to ordinary distributions (Fedora, Debian/Ubuntu, Arch, openSUSE). It never
//! mentions `/home`, and it never mounts `/etc`, `/run` or `/var` wholesale.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

/// Host paths that provide the dynamic linker, shared libraries and the
/// executables needed during ordinary development work.
const RUNTIME_ROOTS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32",
];

/// Selected entries below `/etc`. Anything not in this list stays invisible.
const ETC_ALLOWLIST: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/os-release",
    "/etc/hostname",
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/etc/ca-certificates.conf",
    // Fedora and RHEL place OpenSSL defaults here; without it Node and other
    // TLS clients abort with a crypto configuration error.
    "/etc/crypto-policies",
    "/etc/openssl.cnf",
    "/etc/alternatives",
    "/etc/fonts",
    "/etc/mime.types",
    "/etc/inputrc",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bashrc",
    "/etc/bash.bashrc",
    "/etc/zshrc",
    "/etc/zshenv",
    "/etc/zprofile",
    "/etc/zlogin",
    "/etc/terminfo",
];

#[derive(Debug, Clone)]
pub struct RuntimeBind {
    /// Host path to mount.
    pub host: PathBuf,
    /// Path inside the sandbox (always the same absolute path).
    pub dest: String,
}

#[derive(Debug, Clone)]
pub struct RuntimeSymlink {
    /// Link path inside the sandbox.
    pub dest: String,
    /// Link target, exactly as found on the host.
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct RuntimeLayout {
    pub binds: Vec<RuntimeBind>,
    pub symlinks: Vec<RuntimeSymlink>,
    /// List of read-only roots used by Landlock rules.
    pub path_env: String,
}

/// Discover the runtime for the current host.
///
/// Fails if `/usr` is missing: without it no dynamically linked program can
/// run, and pretending otherwise would produce confusing launch failures.
pub fn discover() -> Result<RuntimeLayout> {
    if !Path::new("/usr").is_dir() {
        bail!("no usable system runtime found: /usr is missing");
    }

    let mut binds = Vec::new();
    let mut symlinks = Vec::new();

    for root in RUNTIME_ROOTS {
        let path = Path::new(root);
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::read_link(path)?;
                // Only accept relative targets: an absolute target such as
                // /home/user/... would mount an unrelated directory.
                if target.is_absolute() {
                    tracing::warn!(
                        "skipping runtime symlink {} -> {} (absolute target)",
                        path.display(),
                        target.display()
                    );
                    continue;
                }
                symlinks.push(RuntimeSymlink {
                    dest: (*root).to_string(),
                    target: target.to_string_lossy().into_owned(),
                });
            }
            Ok(meta) if meta.is_dir() => {
                binds.push(RuntimeBind {
                    host: path.to_path_buf(),
                    dest: (*root).to_string(),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).map_err(|e| {
                    anyhow::anyhow!("cannot inspect runtime path {}: {e}", path.display())
                })
            }
        }
    }

    for entry in ETC_ALLOWLIST {
        let path = Path::new(entry);
        if !path.exists() {
            continue;
        }
        // Bind the real file/directory. `/etc/resolv.conf` is frequently a
        // symlink into /run; the resolved source is mounted at the expected
        // path so name resolution works without exposing /run.
        let resolved = path
            .canonicalize()
            .map_err(|e| anyhow::anyhow!("cannot resolve {}: {e}", path.display()))?;
        binds.push(RuntimeBind {
            host: resolved,
            dest: (*entry).to_string(),
        });
    }

    let path_env = "/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin".to_string();

    Ok(RuntimeLayout {
        binds,
        symlinks,
        path_env,
    })
}
