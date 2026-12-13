# Troubleshooting

## "Bubblewrap (bwrap) is required but was not found"

Install Bubblewrap with your package manager:

```console
$ sudo dnf install bubblewrap
$ sudo apt install bubblewrap
$ sudo pacman -S bubblewrap
```

`SANDBOX_BWRAP=/path/to/bwrap` selects a specific binary. An invalid override
is an error; the tool does not fall back to running without Bubblewrap.

## "Landlock is not available on this kernel"

Landlock needs Linux 5.13 or newer. Check with:

```console
$ sandbox status
  Landlock: available (ABI 11)
```

If the kernel is too old or Landlock is disabled, the launch aborts when
`security.landlock = true`. Running without it is possible by setting
`landlock = false` in the global configuration, but this removes the second
filesystem boundary and is not recommended. The tool never disables it
silently.

## "unprivileged user namespaces" disabled

On distributions that set `kernel.unprivileged_userns_clone=0` (or an
equivalent restriction), namespace creation fails. Enable unprivileged user
namespaces, or do not use this tool on that host. It does not fall back to
unconfined execution.

## "command ... resolves to ... which is not visible inside the sandbox"

The executable lives under your home directory (for example `~/.local/bin` or
an NVM/Cargo install). The sandbox does not mount your home directory by
default. Grant the narrowest directory that contains the program and its
dependencies:

```console
$ sandbox --allow-read ~/.local/bin --allow-read ~/.local/share/claude claude
```

For NVM, mount the version's `bin` and `lib` directories. For Cargo-installed
tools, mount the tool's bin directory; check with `ldd` or a test run whether it
needs data files too.

## An application cannot run or fails at startup

The runtime is deliberately minimal. Common causes:

- Missing `/etc` entries. The allow-list covers the dynamic linker, NSS,
  certificates, crypto policies, shell startup files, fonts and terminfo. A
  tool that needs another `/etc` file will not find it.
- Applications installed under the home directory are not visible; see above.
- Missing host sockets, such as a display or keyring socket. These are blocked
  by design and are not part of the exception system.
- Writes outside `/workspace`, `/tmp`, `/var/tmp` and writable exceptions
  fail with `Read-only file system`.

Check the plan first:

```console
$ sandbox --inspect --allow-read ~/.local/share/claude claude
```

`--inspect` does not launch anything.

## "Read-only file system" inside the workspace

The workspace is read-only when `--read-only` is given or `defaults.read_only
= true`. Remove the flag or change the configuration.

## A deny rule hides a file but the directory still exists

Denylisting is implemented with mounts, because Landlock cannot subtract
permissions. A denied directory appears as an empty, read-only directory; a
denied file is replaced with `/dev/null`. Contents are never accessible.

## A project `.sandbox.toml` is ignored

Project configuration is untrusted until you run:

```console
$ sandbox trust
```

Editing the file afterwards invalidates trust. `sandbox config validate` shows
whether the file is trusted.

## A syscall fails with "Operation not permitted"

The `default` seccomp profile blocks dangerous syscalls, so operations that
need them fail with `EPERM`. Examples: `gdb` and `strace` (`ptrace`), loading a
kernel module, mounting a filesystem, using keyrings. This is intentional.

Check which profile is active:

```console
$ sandbox --inspect -- sh -c true
  seccomp  default syscall denylist applied by the supervisor
```

If a tool needs one of these calls, run it with the filter disabled:

```toml
[security]
seccomp = false
```

The tool never skips the filter silently.

## A tool breaks under `seccomp_profile = "strict"`

The `strict` profile also blocks namespace creation and cross-process
inspection. Some tools (older sandboxes, profilers, container helpers) need
these and fail. Use the `default` profile unless you run untrusted code.

## "seccomp is enabled in the configuration but not available"

Your kernel has no seccomp support. Set `security.seccomp = false` if you
accept the reduced protection; the launch never continues without the filter
you requested.

## Enabling debug output

```console
$ sandbox --debug --inspect claude
$ SANDBOX_LOG=debug sandbox claude
```

Logs go to stderr and never mix with the application's stdout.

## Testing the security properties on your host

```console
$ cargo test
```

The suite checks real access from inside the sandbox. It skips with a message
when Bubblewrap or Landlock is unavailable, rather than passing falsely.
