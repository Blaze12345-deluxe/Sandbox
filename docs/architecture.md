# Architecture

## Goals

- An application launched through `sandbox` sees only its workspace, a minimal
  read-only Linux runtime, private temporary storage, and explicitly granted
  exceptions.
- Enforcement happens in the kernel, never through convention or instructions.
- The default is fail-closed. If a requested mechanism cannot be established,
  nothing runs.

## Process model

```
sandbox (host)
  ├── parse CLI, load configuration, validate, resolve permissions
  ├── discover the host runtime
  ├── build and validate the isolation plan
  ├── print the plan (--inspect stops here)
  └── exec bwrap
        ├── namespaces: user, mount, PID, IPC, UTS, cgroup, network (optional)
        ├── filesystem: built from scratch, no bind of /
        └── exec /run/sandbox/sandbox __inner
              ├── apply Landlock ruleset (fail-closed)
              ├── install the seccomp BPF filter (fail-closed)
              ├── set no_new_privs
              ├── close inherited file descriptors (>= 3)
              └── exec the target application
```

The target application and all of its children inherit the mount namespace,
the Landlock domain and the seccomp filter. The supervisor never re-executes a
command on the host.

## Modules

| Module | Responsibility |
| --- | --- |
| `src/cli.rs` | Argument parsing, admin subcommands (`config`, `trust`, `status`) |
| `src/launcher.rs` | Launch flow, supervisor (`__inner`), exit-code propagation |
| `src/runtime.rs` | Distribution-independent runtime discovery |
| `src/configuration/` | Global and project TOML, trust store |
| `src/permissions/` | Validation, exception mapping, effective permissions |
| `src/isolation/plan.rs` | Single plan used by bwrap, Landlock and inspection |
| `src/isolation/bubblewrap.rs` | Bubblewrap argument construction and spawning |
| `src/isolation/landlock.rs` | Raw Landlock syscalls, ABI handling, selftest |
| `src/isolation/seccomp.rs` | Syscall profiles, BPF program, filter installation |
| `src/ui.rs` | Terminal presentation |
| `src/utils/` | Path helpers, logging, errors |

## The plan

`isolation::plan::build` produces one `SandboxPlan` that contains:

- the host workspace and its internal mount (`/workspace`);
- every read-only runtime and `/etc` bind;
- the exception mounts (`/allowed/<name>`);
- the deny overlays, in order;
- the environment allow-list that is passed in;
- the resolved target command and its mapped sandbox path;
- the Landlock rules and the serialised `InnerPlan`.

The plan is the single source of truth. Bubblewrap arguments, Landlock rules,
`--inspect` output and the tests all use it, so they cannot drift apart.

The plan is passed to the supervisor through the `SANDBOX_INNER_PLAN`
environment variable, which Bubblewrap sets after clearing the environment.
The supervisor removes the variable before exec.

## Runtime discovery

The runtime is discovered from the host at launch:

1. `/usr` is always mounted read-only.
2. `/bin`, `/sbin`, `/lib`, `/lib64`, `/lib32`, `/libx32` are mounted read-only
   if they are real directories, or reproduced as symlinks if the host uses a
   merged-`/usr` layout. Symlinks with absolute targets are skipped, because a
   target such as `/home/user/...` would expose an unrelated directory.
3. A fixed allow-list of `/etc` entries is mounted read-only: the dynamic
   linker cache and configuration, NSS, passwd/group, hosts and resolver
   configuration, timezone, TLS certificates and crypto policies, shells'
   startup files, fonts and terminfo. The rest of `/etc` stays invisible.

Nothing else is taken from the host. `/run`, `/var`, `/sys` and the home
directory are not mounted. `/dev`, `/proc`, `/tmp`, `/var/tmp` and `/run` are
created fresh inside the namespace.

## Exceptions and mapping

Exceptions are canonicalised and validated. They are mounted under
`/allowed/<last-component>`, with numeric suffixes on collision. The original
host path is never mounted, and a host path is only exposed at the leaf the
user named:

```
--allow-read ~/Documents/shared  ->  /allowed/shared
```

The longest matching mount wins when mapping the target executable into the
sandbox. Exceptions that contain the workspace, the filesystem root or the
whole home directory are rejected.

## Deny rules

Landlock only adds permissions; it cannot subtract them. Deny rules therefore
use the mount layer:

- A deny path that is not exposed at all is simply absent from the sandbox.
- A deny directory inside the workspace or an exception is covered by an empty
  tmpfs that is remounted read-only.
- A deny file inside an exposed mount is replaced with `/dev/null`.

Deny overlays are applied after every bind, so they override the workspace and
exception mounts. A deny rule that contains the workspace is rejected, because
the workspace must stay accessible by definition.

## Landlock

`isolation/landlock.rs` talks to the kernel directly:

1. Query the ABI with `landlock_create_ruleset(NULL, 0, VERSION)`.
2. Build a ruleset handling every filesystem right the ABI supports
   (`REFER` from ABI 2, `TRUNCATE` from ABI 3, `IOCTL_DEV` from ABI 5).
3. Add one `PATH_BENEATH` rule per allowed path. Read-only rules allow
   `READ_FILE`, `READ_DIR` and `EXECUTE`; writable rules add creation,
   removal, truncation, `REFER` and device ioctls.
4. The root `/` gets `READ_DIR` only, so applications can list the visible
   root without making any file readable.
5. Set `PR_SET_NO_NEW_PRIVS`, then `landlock_restrict_self`.

Any failure aborts the launch with exit code 126. The ABI used is shown by
`--inspect` and `sandbox status`.

## Seccomp

`isolation/seccomp.rs` builds a BPF program from a denylist and installs it
with `seccomp(SECCOMP_SET_MODE_FILTER)`. The program:

1. Rejects any non-native ABI (`ENOSYS`) instead of comparing the wrong
   syscall table.
2. Rejects the x32 number range on x86-64.
3. Returns `EPERM` for each denied syscall number.
4. For `strict`, also checks the flags argument of `clone` and reports `clone3`
   as missing so the C library falls back.
5. Allows everything else.

The filter is compiled from `libc` syscall constants, so it matches the
architecture of the build. `check_available` runs on the host before Bubblewrap
starts and fails the launch if the kernel cannot enforce a filter.

## File descriptors

The supervisor closes everything above stderr with `close_range(3, ~0, 0)`
(falling back to a bounded loop) before exec. An inherited descriptor would
otherwise bypass the mount namespace and expose a host file through
`/proc/self/fd`.

## Exit codes

- The target's exit code is propagated.
- A signal termination is reported as `128 + signal`.
- Isolation or configuration failures exit with 1 (launch) or 126 (supervisor),
  and the target is never started.
