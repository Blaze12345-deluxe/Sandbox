//! Seccomp syscall filtering (raw BPF, no external bindings).
//!
//! Seccomp is the third, independent boundary. Bubblewrap and Landlock restrict
//! what the application can reach; seccomp restricts what it can ask the kernel
//! to do. The filter is a denylist of syscalls that are never needed by normal
//! tools and are common building blocks for kernel exploitation or for
//! escaping a sandbox (module loading, `ptrace`, `mount`, `bpf`, io_uring).
//!
//! Profiles:
//!
//! - `default` blocks the dangerous syscalls above.
//! - `strict` adds syscalls that create namespaces, inspect or patch other
//!   processes, and set up kernel watchdogs.
//!
//! Unknown ABIs (for example a 32-bit binary on a 64-bit kernel) receive
//! `ENOSYS` for every syscall instead of being filtered by number against the
//! wrong table. That is fail-closed: the filter never allows an unmatched ABI.
//!
//! Enforcement is fail-closed: if seccomp is requested and cannot be applied,
//! the launch is aborted.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// The syscall denylist profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeccompProfile {
    /// Block dangerous kernel interfaces.
    #[default]
    Default,
    /// `default` plus namespace creation and cross-process inspection.
    Strict,
}

impl SeccompProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            SeccompProfile::Default => "default",
            SeccompProfile::Strict => "strict",
        }
    }
}

// BPF instruction encoding, from include/uapi/linux/bpf_common.h and
// include/uapi/linux/filter.h.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// Seccomp return values, from include/uapi/linux/seccomp.h.
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

// Audit architectures, from include/uapi/linux/audit.h.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

// `struct seccomp_data` offsets: `int nr` then `__u32 arch`, then
// `__u64 instruction_pointer`, then `__u64 args[6]`.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0: u32 = 16;

// Namespace flags that `clone` must not create under `strict`.
const CLONE_NAMESPACE_FLAGS: u32 = 0x7e02_0000;

// errno values encoded in the low 16 bits of SECCOMP_RET_ERRNO.
const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn native_arch() -> Result<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(AUDIT_ARCH_X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(AUDIT_ARCH_AARCH64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        bail!(
            "seccomp profiles are implemented for x86-64 and aarch64 only; \
             disable security.seccomp on this architecture"
        )
    }
}

/// Syscalls in the `default` profile.
fn default_denied() -> Vec<libc::c_long> {
    vec![
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_reboot,
        libc::SYS_acct,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_clock_adjtime,
        libc::SYS_adjtimex,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_open_by_handle_at,
        libc::SYS_quotactl,
        libc::SYS_vhangup,
        libc::SYS_syslog,
        libc::SYS_iopl,
        libc::SYS_ioperm,
    ]
}

/// Syscalls added by the `strict` profile.
fn strict_denied() -> Vec<libc::c_long> {
    vec![
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_getfd,
        libc::SYS_process_madvise,
        libc::SYS_kcmp,
        libc::SYS_fanotify_init,
    ]
}

fn denied_syscalls(profile: SeccompProfile) -> Vec<libc::c_long> {
    let mut list = default_denied();
    if profile == SeccompProfile::Strict {
        list.extend(strict_denied());
    }
    list
}

/// Build the BPF program for a profile.
fn program(profile: SeccompProfile, arch: u32) -> Vec<libc::sock_filter> {
    // 1. Reject any ABI whose syscall table we are not filtering.
    let mut prog = vec![
        stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        jump(BPF_JMP | BPF_JEQ, arch, 1, 0),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
    ];

    // 2. The x32 ABI shares the x86-64 table but uses a different number
    //    space; refuse it instead of comparing the wrong numbers.
    #[cfg(target_arch = "x86_64")]
    {
        prog.push(jump(BPF_JMP | BPF_JGE, 0x4000_0000, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS));
    }

    // 3. Denylist: return EPERM for a matching syscall.
    for nr in denied_syscalls(profile) {
        prog.push(jump(BPF_JMP | BPF_JEQ, nr as u32, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
    }

    // 4. Strict also refuses namespace creation through `clone`.
    if profile == SeccompProfile::Strict {
        // clone3 takes its flags behind a pointer that seccomp cannot read, so
        // report it as missing and let the C library fall back to `clone`.
        prog.push(jump(BPF_JMP | BPF_JEQ, libc::SYS_clone3 as u32, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS));

        prog.push(jump(BPF_JMP | BPF_JEQ, libc::SYS_clone as u32, 0, 3));
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0));
        prog.push(jump(BPF_JMP | BPF_JSET, CLONE_NAMESPACE_FLAGS, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
    }

    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog
}

/// Check that this kernel can enforce a seccomp filter at all.
pub fn check_available() -> Result<()> {
    let actions =
        std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail").map_err(|err| {
            anyhow::anyhow!(
                "seccomp is enabled in the configuration but the kernel does not expose it \
                 (cannot read /proc/sys/kernel/seccomp/actions_avail: {err}); \
                 refusing to launch with the filter you asked for"
            )
        })?;
    if !actions.split_whitespace().any(|a| a == "errno") {
        bail!(
            "seccomp is enabled but this kernel cannot return errno from a filter \
             (actions_avail: {}); refusing to launch",
            actions.trim()
        );
    }
    Ok(())
}

/// Apply the profile to the current process. Call it inside the namespace,
/// after Landlock, and before exec.
pub fn apply(profile: SeccompProfile) -> Result<()> {
    let arch = native_arch()?;
    let prog = program(profile, arch);
    let filter = libc::sock_fprog {
        len: prog.len() as libc::c_ushort,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };

    // Seccomp requires no_new_privs. It also stops setuid binaries from
    // regaining privileges; Landlock sets it too, but seccomp may run alone.
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error())
            .map_err(|err| anyhow::anyhow!("cannot set no_new_privs before seccomp: {err}"));
    }

    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
            0 as libc::c_ulong,
            &filter as *const libc::sock_fprog,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error()).map_err(|err| {
            anyhow::anyhow!(
                "cannot install the seccomp filter ({}): {err}",
                profile.as_str()
            )
        });
    }

    Ok(())
}
