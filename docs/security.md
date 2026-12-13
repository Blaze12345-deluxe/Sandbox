# Security model

## What is enforced

| Layer | Mechanism | Protects against |
| --- | --- | --- |
| Namespaces | Bubblewrap: user, mount, PID, IPC, UTS, cgroup, network (optional) | Seeing host processes, mounts, IPC objects and (optionally) networks |
| Filesystem | Filesystem built from scratch; only named host paths are bound | Reaching the host home, other projects, documents, sockets |
| Filesystem (2nd) | Landlock allow-list applied inside the namespace | Paths becoming reachable through mounts, symlinks, `/proc`, or bugs in the mount setup |
| Syscalls | Seccomp BPF denylist applied by the supervisor | Module loading, `ptrace`, `bpf`, io_uring, `mount` and other kernel attack surface |
| Environment | Empty environment plus an allow-list | Credential and socket variables leaking in |
| Descriptors | All descriptors above stderr are closed before exec | Host files reachable through inherited fds |
| Privileges | `no_new_privs`, all capabilities dropped | Regaining privileges through setuid binaries |
| Project config | Content-bound trust store (SHA-256) | A repository silently widening its own access |

Bubblewrap, Landlock and seccomp are independent. A mistake in the mount plan
still meets the Landlock allow-list, which only names the workspace, the
runtime, `/proc`, `/dev`, `/tmp`, `/run`, `/var/tmp` and the explicit
exceptions. A bug that bypasses both still meets the syscall denylist.

Seccomp profiles:

| Profile | Blocks |
| --- | --- |
| `default` (default) | `mount`, `umount2`, `pivot_root`, `chroot`, `ptrace`, `process_vm_readv/writev`, `bpf`, `userfaultfd`, `perf_event_open`, `kexec_*`, module loading, swap, `reboot`, `acct`, time changes, hostname changes, keyrings, io_uring, `open_by_handle_at`, `quotactl`, `vhangup`, `syslog`, `iopl`, `ioperm` |
| `strict` | `default` plus `unshare`, `setns`, `clone` with namespace flags, `clone3`, `pidfd_open`, `pidfd_getfd`, `process_madvise`, `kcmp`, `fanotify_init` |

Blocked syscalls return `EPERM`, except `clone3`, which returns `ENOSYS` so
that the C library falls back to `clone`. The filter accepts only the native
x86-64 (or aarch64) ABI; any other ABI receives `ENOSYS` for every syscall and
cannot run. The filter is inherited across `fork` and `exec`.

## Guarantees

For a normal launch (no exceptions):

- The workspace is the only writable host-backed directory.
- The workspace's parent and siblings are not mounted anywhere.
- The host home directory and every path outside the mounts do not exist in
  the namespace.
- `/tmp`, `/var/tmp`, `/dev`, `/proc` and `/run` are private.
- Host sockets are not reachable.
- The environment contains only allow-listed variables plus a fixed set of
  safe defaults (`PATH`, `HOME=/workspace`, `USER`, `LOGNAME`, `SHELL`,
  `TMPDIR`, `PWD`).
- Sockets and credentials are not passed unless a user explicitly mounts them.

## Known limitations

Read these before trusting `sandbox` with hostile code.

1. **Hard links are not separable.** A hard link that already exists inside
   the workspace shares its inode with a file outside the workspace. Both
   names point to the same data, so the content stays readable and writable
   through the workspace name. No path-based mechanism (including Landlock)
   can split two names for one inode. Tests pin this behaviour. Do not put
   hard links to sensitive files into a workspace, and do not treat a
   workspace as a security boundary between two mutually untrusted users.

2. **Deny is implemented with mounts, not Landlock.** Landlock rules are
   additive. A denied directory is replaced by an empty read-only directory,
   so the directory entry itself is still observable (empty). A denied file is
   replaced with `/dev/null`. The contents are never accessible.

3. **The workspace is shared, not copied.** Changes made inside the sandbox are
   changes on the host. A process that can write the workspace can corrupt it.

4. **Seccomp is a denylist, not a capability jail.** It blocks known-dangerous
   syscalls but allows everything else, including the network syscalls when
   networking is enabled. A kernel bug in an allowed syscall is not covered.
   The filter is installed by the supervisor after Landlock, so the supervisor
   itself runs unfiltered for a few instructions. `gdb` and other debuggers do
   not work inside the default profile because `ptrace` is blocked.

5. **Kernel and Bubblewrap are trusted.** This is namespace and Landlock
   isolation, not a virtual machine. A kernel vulnerability or a compromised
   `bwrap` binary can break it. Keep the kernel patched and install Bubblewrap
   from your distribution.

6. **Unprivileged user namespaces are required.** On distributions that
   disable them (`kernel.unprivileged_userns_clone=0`), launches fail. The tool
   does not fall back to running without namespaces.

7. **`--allow-read` is recursive.** It exposes the whole subtree of the path
   you name. Choose narrow directories. Paths that contain the workspace, `/`,
   or your home directory are rejected.

8. **Network is separate from files.** Networking does not grant filesystem
   access, and a writable workspace does not grant network access. A sandbox
   with networking enabled can still exfiltrate anything it can read, such as
   workspace contents; keep secrets out of the workspace or disable the
   network.

9. **Environment variables are safe defaults, not identity.** `USER` and
   `LOGNAME` are set to `sandbox`; `/etc/passwd` is mounted read-only for NSS.
   Host identity is not provided.

10. **No credential passing yet.** API keys, SSH keys and cloud credentials are
    never inherited. If an application needs a specific file, mount that exact
    file or its narrow directory with `--allow-read`. Do not mount `~/.ssh`.

11. **Interactive terminals work through the inherited stdio.** `/dev` is
    private; a host terminal is not exposed as a device.

12. **Shared memory and IPC are private.** `/dev/shm` and SysV/POSIX IPC are
    namespace-local. Applications that rely on host IPC (for example a display
    server socket) will not work unless explicitly configured, and the tool
    does not provide such exceptions.

## Failure behaviour

Fail-closed by default:

- Missing Bubblewrap: abort.
- Landlock requested but unavailable: abort.
- Seccomp requested but the kernel cannot enforce it: abort.
- Invalid configuration: abort.
- Exception or deny path that would expose the workspace or home: abort.
- Command under the home directory: abort with guidance instead of executing it.
- Landlock or descriptor closing fails inside the supervisor: abort, exit 126.

The tool never silently disables Landlock, skips namespaces, or executes the
target on the host.

## Reporting

`--inspect` prints the plan before anything is established and says so. It
lists mounts, denies, network state, the Landlock ABI, the seccomp profile and
the Bubblewrap version. `sandbox status` reports kernel capabilities. These outputs describe
the plan, not a guarantee that the launch will succeed.

## Verification

The integration tests check behaviour from inside the sandbox: hidden paths,
read-only runtime, private temporary storage, symlink escapes, inherited file
descriptors, child-process inheritance, deny precedence, project-config trust,
network isolation and Landlock enforcement without Bubblewrap. A successful
application launch alone is never used as proof of security.
