//! Landlock integration (raw syscalls, no external bindings).
//!
//! Landlock is the second, independent filesystem boundary. Bubblewrap builds
//! the visible filesystem; Landlock then denies access to everything outside
//! an explicit allow-list, even if a path becomes reachable through a mount, a
//! symlink or an inherited file descriptor.
//!
//! Enforcement is fail-closed: if Landlock is requested and cannot be applied,
//! the launch is aborted.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::permissions::Access;

// Access rights, from include/uapi/linux/landlock.h.
const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_FS_REFER: u64 = 1 << 13;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

const RULE_TYPE_PATH_BENEATH: u32 = 1;
const CREATE_RULESET_VERSION: u32 = 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

fn errno(context: &str) -> anyhow::Error {
    let err = std::io::Error::last_os_error();
    anyhow::anyhow!("{context}: {err}")
}

/// Query the supported Landlock ABI version.
pub fn abi_version() -> Result<u32> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_char>(),
            0usize,
            CREATE_RULESET_VERSION as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(errno("Landlock is not available on this kernel"));
    }
    Ok(ret as u32)
}

fn handled_rights(abi: u32) -> u64 {
    let mut rights = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        rights |= ACCESS_FS_REFER;
    }
    if abi >= 3 {
        rights |= ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        rights |= ACCESS_FS_IOCTL_DEV;
    }
    rights
}

fn read_rights(abi: u32) -> u64 {
    let mut rights = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
    if abi >= 5 {
        rights |= ACCESS_FS_IOCTL_DEV;
    }
    rights
}

fn write_rights(abi: u32) -> u64 {
    let mut rights = read_rights(abi)
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        rights |= ACCESS_FS_REFER;
    }
    if abi >= 3 {
        rights |= ACCESS_FS_TRUNCATE;
    }
    rights
}

/// Rights that are valid on a non-directory inode.
fn file_rights(rights: u64, writable: bool) -> u64 {
    let mut allowed = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE;
    if writable {
        allowed |= ACCESS_FS_WRITE_FILE | ACCESS_FS_IOCTL_DEV;
        if rights & ACCESS_FS_TRUNCATE != 0 {
            allowed |= ACCESS_FS_TRUNCATE;
        }
    }
    allowed
}

fn open_path(path: &Path) -> Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path {} contains a NUL byte", path.display()))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(errno(&format!(
            "cannot open {} for a Landlock rule",
            path.display()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Self-test entry point (debug builds only): apply a ruleset that allows only
/// `allowed_dir`, then check that `allowed_dir` is still readable and that
/// `denied` is not. Returns whether the enforced behaviour was as expected.
pub fn selftest(allowed_dir: &str, denied: &str) -> Result<bool> {
    if allowed_dir.is_empty() || denied.is_empty() {
        bail!("usage: sandbox __landlock-selftest <allowed-dir> <denied-path>");
    }
    let rule = (allowed_dir.to_string(), Access::ReadOnly);
    apply(&[rule]).context("cannot apply Landlock in selftest")?;

    let allowed_ok = std::fs::read_dir(allowed_dir).is_ok();
    let denied_blocked = std::fs::File::open(denied).is_err();
    eprintln!("selftest: allowed_dir_readable={allowed_ok} denied_blocked={denied_blocked}");
    Ok(allowed_ok && denied_blocked)
}

/// Apply the Landlock ruleset to the current process.
///
/// Must run after Bubblewrap has created the mount namespace and before the
/// target application is executed. Returns the ABI version used.
pub fn apply(rules: &[(String, Access)]) -> Result<u32> {
    let abi = abi_version()
        .context("seccomp/Landlock failure is fatal because fail_closed is enabled")?;
    let handled = handled_rights(abi);

    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0 as libc::c_uint,
        )
    };
    if ruleset_fd < 0 {
        return Err(errno("cannot create Landlock ruleset"));
    }
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset_fd as i32) };

    for (path, access) in rules {
        let path = Path::new(path);
        // `/` only needs to be listable: applications commonly call readdir on
        // the root. Granting READ_DIR there still keeps every file outside the
        // allow-list unreadable, because rules never add READ_FILE.
        let is_dir = std::fs::metadata(path)
            .with_context(|| format!("cannot stat {} for a Landlock rule", path.display()))?
            .is_dir();
        let allowed = if path == Path::new("/") {
            ACCESS_FS_READ_DIR
        } else if is_dir {
            match access {
                Access::ReadOnly => read_rights(abi),
                Access::ReadWrite => write_rights(abi),
            }
        } else {
            file_rights(handled, access.is_writable())
        };
        let parent = open_path(path)?;
        let rule = PathBeneathAttr {
            allowed_access: allowed,
            parent_fd: parent.as_raw_fd(),
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                RULE_TYPE_PATH_BENEATH as libc::c_uint,
                &rule as *const PathBeneathAttr,
                0 as libc::c_uint,
            )
        };
        if ret != 0 {
            return Err(errno(&format!(
                "cannot add Landlock rule for {} ({:?})",
                path.display(),
                access
            )));
        }
    }

    // Landlock requires no_new_privs. This also stops setuid binaries from
    // regaining privileges inside the sandbox.
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        return Err(errno("cannot set no_new_privs before Landlock"));
    }

    let ret = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0) };
    if ret != 0 {
        return Err(errno("cannot enforce Landlock restrictions"));
    }

    Ok(abi)
}
