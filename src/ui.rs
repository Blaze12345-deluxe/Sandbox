//! Terminal presentation.
//!
//! The launch banner describes the plan. It deliberately does not claim that
//! isolation is active before the namespace exists. `--inspect` prints the
//! same plan and exits without launching anything.

use std::io::IsTerminal;

use crate::isolation::plan::{deny_method_label, SandboxPlan, ALLOWED_ROOT};
use crate::utils::paths;

pub struct Style {
    pub colour: bool,
}

impl Style {
    pub fn detect() -> Self {
        let colour = std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
        Self { colour }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.colour {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn ok(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn warn(&self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn accent(&self, text: &str) -> String {
        self.paint("36", text)
    }
}

const TITLE_WIDTH: usize = 44;

fn banner(style: &Style) -> String {
    let title = format!("SANDBOX v{}", env!("CARGO_PKG_VERSION"));
    let inner = TITLE_WIDTH - 2;
    let pad = inner.saturating_sub(title.len());
    let left = pad / 2;
    let right = pad - left;
    let mut out = String::new();
    out.push_str(&style.dim(&format!("╭{}╮", "─".repeat(inner))));
    out.push('\n');
    out.push_str(&style.dim("│"));
    out.push_str(&format!(
        "{}{}{}",
        " ".repeat(left),
        style.bold(&title),
        " ".repeat(right)
    ));
    out.push_str(&style.dim("│"));
    out.push('\n');
    out.push_str(&style.dim(&format!("╰{}╯", "─".repeat(inner))));
    out.push('\n');
    out
}

/// Print the plan. `inspecting` changes only the wording: nothing has been
/// established yet in either case at this point.
pub fn print_plan(plan: &SandboxPlan, inspecting: bool, verbose: bool) {
    let style = Style::detect();
    print!("{}", banner(&style));

    if inspecting {
        println!(
            "{}",
            style.warn("Isolation plan (nothing is enforced yet).")
        );
    } else {
        println!("{}", style.dim("Building the isolation plan."));
    }
    println!();

    println!("{}", style.bold("Workspace:"));
    println!(
        "  {}  ->  /workspace ({})",
        style.accent(&plan.workspace_host.display().to_string()),
        if plan.workspace_read_only {
            "read-only"
        } else {
            "read-write"
        }
    );
    println!();

    println!("{}", style.bold("Read-only system mounts:"));
    for mount in plan.mounts.iter().filter(|m| {
        m.kind != crate::isolation::plan::MountKind::Workspace && !m.access.is_writable()
    }) {
        println!("  {}", mount.dest);
    }
    if verbose {
        for link in &plan.symlinks {
            println!("  {} -> {}", link.dest, link.target);
        }
    }
    println!();

    println!("{}", style.bold("Writable mounts:"));
    let mut any_writable = false;
    for mount in plan.mounts.iter().filter(|m| m.access.is_writable()) {
        any_writable = true;
        println!("  {}  ({})", mount.dest, paths::pretty(&mount.host));
    }
    if plan.tmp_enabled {
        any_writable = true;
        println!("  /tmp  (private tmpfs, {} MB)", plan.tmp_size_mb);
        println!("  /var/tmp  (private tmpfs)");
    }
    if !any_writable {
        println!("  {}", style.dim("none"));
    }
    println!();

    if !plan.denies.is_empty() {
        println!("{}", style.bold("Denied:"));
        for deny in &plan.denies {
            let target = deny
                .dest
                .as_deref()
                .map(|d| format!(" -> {d}"))
                .unwrap_or_default();
            println!(
                "  {}  {}{}",
                paths::pretty(&deny.host),
                deny_method_label(deny.method),
                target
            );
        }
        println!();
    }

    println!("{}", style.bold("Blocked by design:"));
    println!("  host home directory (except the workspace)");
    println!("  SSH keys, cloud and git credentials, browser profiles");
    println!("  host sockets (Docker, SSH agent, display, dbus)");
    println!("  other projects and documents");
    println!();

    println!("{}", style.bold("Network:"));
    println!(
        "  {}",
        if plan.network {
            "enabled (separate from filesystem access)"
        } else {
            "disabled (private network namespace)"
        }
    );
    println!();

    let bwrap_version = plan
        .bwrap_version
        .strip_prefix("bubblewrap ")
        .unwrap_or(&plan.bwrap_version);
    println!("{}", style.bold("Security:"));
    println!(
        "  {}  {bwrap_version} ({})",
        style.ok("bubblewrap"),
        plan.bwrap.display()
    );
    if plan.landlock {
        println!(
            "  {}  filesystem allow-list applied by the supervisor",
            style.ok("Landlock")
        );
        if let Some(abi) = plan.landlock_abi {
            println!("  {}  ABI {abi}", style.dim("Landlock"));
        }
    } else {
        println!(
            "  {}  disabled (reduced protection)",
            style.warn("landlock")
        );
    }
    if plan.seccomp {
        println!(
            "  {}  {} syscall denylist applied by the supervisor",
            style.ok("seccomp"),
            plan.seccomp_profile.as_str()
        );
    } else {
        println!("  {}  disabled (reduced protection)", style.warn("seccomp"));
    }
    println!();

    if verbose {
        println!("{}", style.bold("Environment:"));
        for (key, value) in &plan.env {
            println!("  {key}={value}");
        }
        println!();
    }

    if !plan.warnings.is_empty() {
        println!("{}", style.bold("Warnings:"));
        for warning in &plan.warnings {
            println!("  {}", style.warn(warning));
        }
        println!();
    }

    if inspecting {
        println!("{}", style.bold("Command:"));
        println!("  {}", plan.command_display);
        println!();
        println!(
            "{}",
            style.dim("No application was launched. Remove --inspect to run it.")
        );
    } else {
        println!("{}", style.bold("Launching:"));
        println!("  {}", plan.command_display);
        println!();
    }
}

/// Short form used when the plan is only summarised (quiet mode).
pub fn print_quiet_summary(plan: &SandboxPlan) {
    let style = Style::detect();
    let _ = ALLOWED_ROOT;
    let mechanisms = match (plan.landlock, plan.seccomp) {
        (true, true) => "bubblewrap + landlock + seccomp",
        (true, false) => "bubblewrap + landlock",
        (false, true) => "bubblewrap + seccomp",
        (false, false) => "bubblewrap",
    };
    eprintln!(
        "sandbox: {} workspace {} ({mechanisms})",
        if plan.workspace_read_only {
            "read-only"
        } else {
            "read-write"
        },
        paths::pretty(&plan.workspace_host)
    );
    let _ = style;
}

/// Print a normal launch banner (same plan, "launching" wording).
pub fn print_launch(plan: &SandboxPlan, verbose: bool) {
    print_plan(plan, false, verbose);
}
