# Configuration

Two TOML files are read:

| Scope | Path |
| --- | --- |
| Global | `$XDG_CONFIG_HOME/sandbox/config.toml` or `~/.config/sandbox/config.toml` |
| Project | `<workspace>/.sandbox.toml` |

Precedence, strongest first: CLI flags, trusted project configuration, global
configuration, built-in defaults.

## Global configuration

```toml
[defaults]
network = true            # default for the network namespace
read_only = false         # mount the workspace read-only by default
isolate_processes = true  # unshare the PID namespace

[security]
bubblewrap = true         # required; false is rejected
landlock = true           # fail the launch if Landlock is unavailable
seccomp = true            # install a syscall denylist
seccomp_profile = "default" # "default" or "strict"
fail_closed = true        # required; false is rejected

[filesystem]
system_runtime = true     # mount the minimal read-only runtime
allow_read = []           # always-on read-only exceptions
allow_write = []          # always-on read-write exceptions
deny = []                 # paths that must stay inaccessible

[environment]
allowlist = [
  "TERM",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "COLORTERM",
]

[temporary]
enabled = true            # private /tmp and /var/tmp
size_limit_mb = 512       # kernel-enforced tmpfs size
```

Relative paths in `allow_read`, `allow_write` and `deny` are resolved against
the workspace. `~` expands to the user's home directory.

### Seccomp profiles

`seccomp_profile` selects the syscall denylist:

| Profile | Effect |
| --- | --- |
| `default` | Blocks module loading, `ptrace`, `bpf`, io_uring, `mount`, `perf_event_open`, `userfaultfd`, keyrings, `reboot`, time and hostname changes, and other kernel interfaces that normal tools do not need. |
| `strict` | `default` plus namespace creation (`unshare`, `setns`, `clone` with namespace flags), `pidfd_getfd`, `process_madvise` and kernel watchdogs. Use it for untrusted code; some tools may break. |

Blocked calls return `EPERM`. `gdb` does not work with the `default` profile.
Set `seccomp = false` only if you accept running without the syscall filter.
If the kernel cannot install a filter, the launch aborts.

## Project configuration

```toml
[network]
enabled = true

[filesystem]
read = ["/home/user/Documents/reference-material"]
write = ["/home/user/Projects/shared"]
deny = ["/home/user/.ssh"]
```

The project file cannot set environment variables or temporary-storage
options; those stay global.

## Trust

A project file arrives with the repository, so it is untrusted by default and
is **not parsed or applied**. A warning is printed on every launch.

Trust the current contents explicitly:

```console
$ cd ~/Projects/apps
$ sandbox trust
Trusted /home/user/Projects/apps/.sandbox.toml (contents are now bound to this exact file).
```

Trust is stored in `~/.config/sandbox/trusted.toml` as a SHA-256 of the file
contents. Editing the file invalidates trust, and the file is ignored again
until you trust it once more. You can also pass a path: `sandbox trust
path/to/.sandbox.toml`.

## Exceptions

| Flag | Sandbox path | Access |
| --- | --- | --- |
| `--allow-read PATH` | `/allowed/<name>` | read-only |
| `--allow-write PATH` | `/allowed/<name>` | read-write |

`<name>` is the last path component, sanitised, with numeric suffixes on
collisions. The host path is never mounted; only the leaf you named is
exposed. A path requested both ways is writable. Exceptions that contain the
workspace, `/`, or the whole home directory are rejected.

## Deny

`--deny PATH` (and `deny` in config) wins over every allow rule:

- Not exposed at all: the path simply does not exist inside the sandbox.
- Directory inside the workspace or an exception: mounted as an empty,
  read-only directory.
- File inside the workspace or an exception: replaced by `/dev/null`.
- A deny that contains the workspace, `/`, or `/usr` is rejected.

## CLI reference

```
sandbox [OPTIONS] COMMAND [ARGS...]

  -d, --directory DIR       workspace directory (default: current directory)
      --read-only           mount the workspace read-only
      --allow-read PATH     read-only exception (repeatable)
      --allow-write PATH    read-write exception (repeatable)
      --deny PATH           deny path (repeatable)
      --network STATE       enabled | disabled
      --inspect             print the plan and exit without launching
  -q, --quiet               no banner
  -v, --verbose             more diagnostics (repeatable)
      --debug               debug logging
      --help, --version
```

Admin commands:

```
sandbox config [show|path|validate|edit]
sandbox trust [FILE]
sandbox status
```

## Validation

Launch aborts if any of these fail:

- The workspace does not exist, is not a directory, or is `/`.
- An exception path does not exist or is not accessible.
- A path would expose `/`, the whole home directory, or the workspace's parent.
- A deny rule contains the workspace, `/`, or `/usr`.
- Global or trusted project TOML is malformed or has unknown keys.
- `fail_closed = false` or `bubblewrap = false`.
- An unknown `seccomp_profile` value.
- Seccomp is enabled but the kernel cannot enforce a filter.
- The target command cannot be found in a sandbox-visible location.

Unknown keys are rejected, so typos do not silently weaken a configuration.

## Environment

Only the variables named in `[environment] allowlist` are copied from the
host. The sandbox also sets `PATH`, `HOME=/workspace`, `USER=sandbox`,
`LOGNAME=sandbox`, `SHELL=/bin/sh`, `TMPDIR=/tmp` and `PWD=/workspace`.
`TERM` defaults to `xterm-256color` when the host does not provide it.

`SSH_AUTH_SOCK`, cloud credentials and every other host variable are not
passed.
