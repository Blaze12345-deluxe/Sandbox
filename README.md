# sandbox

A Linux command-line tool that runs applications in a strongly isolated
filesystem. It is built for AI coding agents and normal development tools:
give them the files they need, not the filesystem you own.

```console
$ cd ~/Projects/apps
$ sandbox claude
```

Inside the sandbox, the application sees:

```
/
├── workspace/      your selected directory, read-write
├── usr/  bin/  lib/  lib64/   minimal runtime, read-only
├── etc/            a small, read-only set of configuration files
├── tmp/  var/tmp/  private, size-limited temporary storage
├── proc/           isolated process view
├── dev/            minimal device set
└── allowed/        only paths you explicitly granted
```

It does not see your home directory, SSH keys, browser profiles, other
projects, Docker sockets, or credential stores.

## Contents

- [How the isolation works](#how-the-isolation-works)
- [Requirements](#requirements)
- [Build and install](#build-and-install)
- [Usage](#usage)
- [Configuration](#configuration)
- [Security status (honest)](#security-status-honest)
- [Testing](#testing)
- [License](#license)

## How the isolation works

Three independent layers, all enforced by the kernel:

1. **Bubblewrap** builds the mount, PID, user, IPC, UTS and (optionally)
   network namespaces, and constructs the filesystem from scratch. Only the
   workspace is bind-mounted from the host; the workspace's parent is never
   mounted. Then **Landlock** is applied inside that namespace by a small
   supervisor process, which allows filesystem access only to the workspace,
   the runtime and the explicit exceptions. Landlock is not optional by
   accident: if it is enabled and unavailable, the launch aborts.

   Then **seccomp** installs a syscall denylist (`default` or `strict`), so the
   application cannot load kernel modules, call `ptrace`, use `bpf`, io_uring
   or mount filesystems, even if it finds a kernel bug.

After that, inherited file descriptors are closed and the target application
is executed. Restrictions are inherited by every child process.

```
host process
  └── bwrap  (namespaces + private filesystem)
        └── sandbox __inner  (Landlock + seccomp + close fds)
              └── your command and all of its children
```

## Requirements

- Linux with unprivileged user namespaces enabled
- Bubblewrap (`bwrap`) 0.6 or newer
- Landlock (kernel 5.13+, ABI 1+). The strongest available ABI is used.
- Seccomp support (all current Linux kernels).

Fedora: `sudo dnf install bubblewrap`
Debian/Ubuntu: `sudo apt install bubblewrap`
Arch: `sudo pacman -S bubblewrap`

Root is not required.

## Build and install

```console
$ cargo build --release
$ install -m 755 target/release/sandbox ~/.local/bin/sandbox
```

## Usage

```console
sandbox claude
sandbox codex
sandbox python script.py
sandbox npm run dev
sandbox --directory ~/Projects/apps bash
sandbox --read-only claude
sandbox --allow-read ~/Documents/shared claude
sandbox --allow-write ~/Projects/shared claude
sandbox --deny ~/Projects/apps/private claude
sandbox --network disabled claude
sandbox --inspect claude
```

Use `--` to separate sandbox options from the command's own options:

```console
sandbox -- node --version
```

Exceptions are mounted below `/allowed/<name>`, never at their original host
paths. They are read-only unless you ask for `--allow-write`. Deny rules win
over allow rules.

Commands that live under your home directory are refused with a clear message,
rather than silently executing on the host. Grant the narrowest directory that
contains them:

```console
sandbox --allow-read ~/.local/share/claude --allow-read ~/.local/bin claude
```

### Configuration

- Global: `~/.config/sandbox/config.toml`
- Project: `<workspace>/.sandbox.toml`

Project configuration is untrusted input. It is ignored until you explicitly
trust its exact contents:

```console
sandbox trust
```

Editing the file afterwards revokes trust.

```console
sandbox config show
sandbox config path
sandbox config validate
sandbox config edit
sandbox status
```

See [docs/configuration.md](docs/configuration.md) for all options.

## Security status (honest)

Implemented and tested:

- Private mount namespace and a filesystem built from scratch
- Workspace mounted alone; parent and sibling directories not visible
- Host home, SSH, documents, other projects, sockets not visible
- Minimal read-only runtime discovered for the host distribution
- Private `/tmp`, `/var/tmp`, `/dev`, `/proc` and `/run`
- Network namespace isolation on request
- Landlock enforcement as a second, independent boundary
- Seccomp syscall denylist with `default` and `strict` profiles
- Inherited file descriptors closed before exec
- Explicit read-only and read-write exceptions
- Deny overlays that override workspace and exception mounts
- Fail-closed behaviour for missing mechanisms, bad config and unknown errors
- 47 integration tests that check real filesystem and syscall access

Not implemented:

- Named profiles (`sandbox profiles list`).
- Cross-compiled release artifacts for ARM64 (build on the target or with a
  cross toolchain).
- Credential passing. No credentials are exposed automatically; use a narrow
  `--allow-read` for a specific file when you must.

Known limitations are listed in [docs/security.md](docs/security.md). This tool
does not claim perfect isolation. It reduces the filesystem an application can
reach to an explicit allow-list, as long as the kernel and Bubblewrap are
trusted.

## Testing

```console
$ cargo test
```

Tests launch the real binary and verify access from inside the sandbox: writes,
hidden paths, symlink escapes, inherited descriptors, deny precedence,
project-config trust, network isolation, Landlock on its own, and seccomp
blocking real syscalls. Tests skip with a message on hosts without Bubblewrap
or Landlock.

## License

MIT. See [LICENSE](LICENSE).
