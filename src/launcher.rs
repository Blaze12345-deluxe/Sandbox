//! Launch flow and the in-sandbox supervisor.

use std::ffi::CString;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::cli::{LaunchCli, NetworkArg, Verbosity};
use crate::isolation::plan::{self, InnerPlan, SandboxPlan};
use crate::isolation::{bubblewrap, landlock, seccomp};
use crate::permissions::{rules, ResolveInput};
use crate::runtime;
use crate::ui;
use crate::utils::logging;

/// Entry point for `sandbox __inner`, which runs inside the Bubblewrap
/// namespace. It applies Landlock, closes inherited descriptors and execs the
/// target application.
pub fn inner_main() -> i32 {
    match inner() {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("sandbox: isolation failed: {err:#}");
            126
        }
    }
}

fn inner() -> Result<()> {
    let raw = std::env::var("SANDBOX_INNER_PLAN")
        .context("missing internal plan (was the sandbox binary invoked directly?)")?;
    let plan: InnerPlan = serde_json::from_str(&raw).context("internal plan is malformed")?;
    // Do not let the plan or any host-layout hint reach the application.
    std::env::remove_var("SANDBOX_INNER_PLAN");

    if plan.landlock {
        let rules: Vec<(String, crate::permissions::Access)> = plan
            .rules
            .iter()
            .map(|r| (r.path.clone(), r.access))
            .collect();
        landlock::apply(&rules).context(
            "Landlock could not be enforced inside the namespace; refusing to run the application",
        )?;
        tracing::debug!("landlock applied");
    }

    if plan.seccomp {
        seccomp::apply(plan.seccomp_profile).context(
            "seccomp could not be enforced inside the namespace; refusing to run the application",
        )?;
        tracing::debug!(profile = plan.seccomp_profile.as_str(), "seccomp applied");
    }

    if plan.command.is_empty() {
        bail!("no command in internal plan");
    }

    // An inherited host descriptor would bypass the mount namespace. Close
    // everything above stderr before exec.
    close_inherited_fds();

    exec(&plan.command)
}

fn close_inherited_fds() {
    let ret = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0 as libc::c_uint) };
    if ret == 0 {
        return;
    }
    let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let max = if max <= 0 { 1024 } else { max.min(65536) } as i32;
    for fd in 3..max {
        unsafe {
            libc::close(fd);
        }
    }
}

fn exec(command: &[String]) -> Result<()> {
    let path = CString::new(command[0].as_bytes())
        .with_context(|| format!("command {} contains a NUL byte", command[0]))?;
    let mut args: Vec<CString> = Vec::with_capacity(command.len());
    for arg in command {
        args.push(
            CString::new(arg.as_bytes())
                .with_context(|| format!("argument {arg:?} contains a NUL byte"))?,
        );
    }
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    unsafe {
        libc::execv(path.as_ptr(), ptrs.as_ptr());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        bail!("cannot execute {}: {err}", command[0]);
    }
    bail!("cannot execute {}: {err}", command[0])
}

/// Launch an application.
pub fn launch(cli: LaunchCli) -> Result<i32> {
    let verbosity = cli.verbosity();
    logging::init(verbosity);

    let command: Vec<String> = cli
        .command
        .iter()
        .map(|arg| {
            arg.to_str().map(str::to_string).ok_or_else(|| {
                anyhow::anyhow!(
                    "non-UTF-8 command arguments are not supported: {}",
                    arg.to_string_lossy()
                )
            })
        })
        .collect::<Result<_>>()?;

    if command.is_empty() {
        bail!("no command given; usage: sandbox [OPTIONS] COMMAND [ARGS...]");
    }

    let workspace = match cli.directory.as_ref() {
        Some(dir) => {
            let expanded = crate::utils::paths::expand_tilde(&dir.to_string_lossy());
            std::env::current_dir()
                .context("cannot read the current directory")?
                .join(expanded)
        }
        None => std::env::current_dir().context("cannot read the current directory")?,
    };

    let network = cli.network.map(|n| match n {
        NetworkArg::Enabled => true,
        NetworkArg::Disabled => false,
    });

    let input = ResolveInput {
        workspace,
        read_only: if cli.read_only { Some(true) } else { None },
        network,
        allow_read: cli.allow_read.clone(),
        allow_write: cli.allow_write.clone(),
        deny: cli.deny.clone(),
    };

    let effective = rules::resolve(&input)?;

    // Security-relevant configuration warnings are always shown, including
    // in quiet mode: silently ignoring project configuration must never go
    // unnoticed.
    for warning in &effective.warnings {
        eprintln!("sandbox: warning: {warning}");
    }

    let runtime_layout = runtime::discover()?;
    let plan = plan::build(&effective, &runtime_layout, &command)?;
    plan::assert_workspace_isolated(&plan)?;

    if cli.inspect {
        ui::print_plan(&plan, true, verbosity >= Verbosity::Verbose);
        return Ok(0);
    }

    if cli.quiet {
        ui::print_quiet_summary(&plan);
    } else {
        ui::print_launch(&plan, verbosity >= Verbosity::Verbose);
    }

    run_bubblewrap(&plan)
}

fn run_bubblewrap(plan: &SandboxPlan) -> Result<i32> {
    let args = bubblewrap::build_args(plan)?;
    tracing::debug!(?args, "bubblewrap arguments");

    let status = Command::new(&plan.bwrap)
        .args(&args)
        .env_clear()
        .status()
        .with_context(|| format!("cannot start {}", plan.bwrap.display()))?;

    if let Some(code) = status.code() {
        return Ok(code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return Ok(128 + signal);
        }
    }
    Ok(1)
}
