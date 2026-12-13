//! Command-line interface.

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use crate::configuration;
use crate::isolation::seccomp::{self, SeccompProfile};
use crate::isolation::{bubblewrap, landlock};
use crate::permissions::rules;
use crate::utils::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verbosity {
    Quiet,
    Normal,
    Verbose,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NetworkArg {
    Enabled,
    Disabled,
}

#[derive(Debug, Parser)]
#[command(
    name = "sandbox",
    version,
    about = "Run applications in an isolated Linux filesystem",
    long_about = "sandbox launches a command with only its workspace, a minimal read-only \
                  system runtime, private /tmp, /dev and /proc, and explicitly configured \
                  exceptions. Bubblewrap builds the namespace; Landlock enforces a second, \
                  independent filesystem boundary.",
    after_help = "Examples:\n  \
        sandbox claude\n  \
        sandbox --directory ~/Projects/apps bash\n  \
        sandbox --read-only python script.py\n  \
        sandbox --allow-read ~/Documents/shared claude\n  \
        sandbox --allow-write ~/Projects/shared claude\n  \
        sandbox --deny ~/Projects/apps/private claude\n  \
        sandbox --network disabled npm test\n  \
        sandbox --inspect claude\n\n\
        Use `--` to stop option parsing:\n  \
        sandbox -- python -c 'print(1)'"
)]
pub struct LaunchCli {
    /// Workspace directory (defaults to the current directory).
    #[arg(short = 'd', long, value_name = "DIR")]
    pub directory: Option<PathBuf>,

    /// Mount the workspace read-only.
    #[arg(long)]
    pub read_only: bool,

    /// Expose PATH read-only at /allowed/<name>.
    #[arg(long = "allow-read", value_name = "PATH")]
    pub allow_read: Vec<String>,

    /// Expose PATH read-write at /allowed/<name>.
    #[arg(long = "allow-write", value_name = "PATH")]
    pub allow_write: Vec<String>,

    /// Deny access to PATH; deny wins over read and write access.
    #[arg(long = "deny", value_name = "PATH")]
    pub deny: Vec<String>,

    /// Network access: enabled or disabled.
    #[arg(long, value_name = "STATE", value_enum)]
    pub network: Option<NetworkArg>,

    /// Print the planned isolation environment and exit without launching.
    #[arg(long)]
    pub inspect: bool,

    /// Suppress the launch banner.
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Increase diagnostic output (-v, -vv).
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Enable debug logging.
    #[arg(long)]
    pub debug: bool,

    /// Command and arguments to run.
    #[arg(
        value_name = "COMMAND",
        num_args = 1..,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    pub command: Vec<OsString>,
}

impl LaunchCli {
    pub fn verbosity(&self) -> Verbosity {
        if self.quiet {
            Verbosity::Quiet
        } else if self.debug || self.verbose >= 2 {
            Verbosity::Debug
        } else if self.verbose == 1 {
            Verbosity::Verbose
        } else {
            Verbosity::Normal
        }
    }
}

pub fn run_launch() -> Result<i32> {
    let cli = LaunchCli::parse();
    crate::launcher::launch(cli)
}

#[derive(Debug, Parser)]
#[command(name = "config", about = "Inspect and validate configuration")]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: Option<ConfigCmd>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Show the effective global configuration.
    Show,
    /// Print configuration file locations.
    Path,
    /// Validate configuration files.
    Validate,
    /// Open the global configuration in $EDITOR.
    Edit,
}

#[derive(Debug, Parser)]
#[command(name = "trust", about = "Trust a project's .sandbox.toml contents")]
pub struct TrustArgs {
    /// Project configuration file (defaults to ./.sandbox.toml).
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Parser)]
#[command(name = "status", about = "Report kernel and security capabilities")]
pub struct StatusArgs {}

pub fn run_admin(args: &[OsString]) -> Result<i32> {
    let sub = args
        .get(1)
        .and_then(|s| s.to_str())
        .context("missing subcommand")?;
    // The dispatch happens before the launch parser, so strip the subcommand
    // name before handing the remaining arguments to the admin parser.
    let mut rest: Vec<OsString> = vec![args
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("sandbox"))];
    rest.extend_from_slice(args.get(2..).unwrap_or_default());

    match sub {
        "config" => {
            let parsed = ConfigArgs::parse_from(rest);
            run_config(parsed)
        }
        "trust" => {
            let parsed = TrustArgs::parse_from(rest);
            run_trust(parsed)
        }
        "status" => {
            let _ = StatusArgs::parse_from(rest);
            print_status()
        }
        other => bail!("unknown subcommand `{other}`"),
    }
}

fn run_config(args: ConfigArgs) -> Result<i32> {
    match args.command.unwrap_or(ConfigCmd::Show) {
        ConfigCmd::Show => {
            let config = configuration::load_global()?;
            println!("# {}", configuration::global_config_path().display());
            print!("{}", rules::describe(&config));
            println!();
            print_project_status()?;
            Ok(0)
        }
        ConfigCmd::Path => {
            println!("{}", configuration::global_config_path().display());
            println!(
                "{}",
                crate::configuration::trust::trust_store_path().display()
            );
            let project = std::env::current_dir()?.join(configuration::project::PROJECT_FILE);
            if project.exists() {
                println!("{}", project.display());
            }
            Ok(0)
        }
        ConfigCmd::Validate => {
            let global_path = configuration::global_config_path();
            if global_path.exists() {
                configuration::validate_file(&global_path)?;
                println!("OK   {}", global_path.display());
            } else {
                println!(
                    "OK   {} (not present, defaults apply)",
                    global_path.display()
                );
            }
            let project = std::env::current_dir()?.join(configuration::project::PROJECT_FILE);
            if project.exists() {
                configuration::validate_file(&project)?;
                let bytes = std::fs::read(&project)?;
                let trusted = crate::configuration::trust::is_trusted(&project, &bytes)?;
                println!(
                    "OK   {}{}",
                    project.display(),
                    if trusted {
                        " (trusted)"
                    } else {
                        " (syntax only; not trusted, so it will be ignored)"
                    }
                );
            }
            Ok(0)
        }
        ConfigCmd::Edit => {
            let path = configuration::global_config_path();
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("cannot create {}", parent.display()))?;
            }
            if !path.exists() {
                std::fs::write(
                    &path,
                    "# sandbox global configuration\n# See `sandbox config show` for defaults.\n",
                )
                .with_context(|| format!("cannot create {}", path.display()))?;
            }
            let editor = std::env::var("VISUAL")
                .or_else(|_| std::env::var("EDITOR"))
                .map_err(|_| {
                    anyhow::anyhow!("set $VISUAL or $EDITOR to edit {}", path.display())
                })?;
            let status = std::process::Command::new(&editor)
                .arg(&path)
                .status()
                .with_context(|| format!("cannot run editor `{editor}`"))?;
            if !status.success() {
                bail!("editor exited with {status}");
            }
            Ok(0)
        }
    }
}

fn print_project_status() -> Result<()> {
    let project = std::env::current_dir()?.join(configuration::project::PROJECT_FILE);
    if !project.exists() {
        println!("Project configuration: none");
        return Ok(());
    }
    let bytes = std::fs::read(&project)?;
    let trusted = crate::configuration::trust::is_trusted(&project, &bytes)?;
    println!(
        "Project configuration: {} ({})",
        project.display(),
        if trusted {
            "trusted"
        } else {
            "UNTRUSTED: ignored"
        }
    );
    Ok(())
}

fn run_trust(args: TrustArgs) -> Result<i32> {
    let path = match args.file {
        Some(path) => path,
        None => std::env::current_dir()?.join(configuration::project::PROJECT_FILE),
    };
    if !path.exists() {
        bail!("{} does not exist", path.display());
    }
    // Validate before recording trust, so malformed files are rejected.
    configuration::validate_file(&path)?;
    crate::configuration::trust::trust_file(&path)?;
    println!(
        "Trusted {} (contents are now bound to this exact file).",
        path.display()
    );
    Ok(0)
}

fn print_status() -> Result<i32> {
    println!("sandbox {}", env!("CARGO_PKG_VERSION"));
    println!();

    println!("Kernel:");
    if let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        println!("  release: {}", release.trim());
    }

    let unprivileged = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|n| n > 0);
    println!(
        "  unprivileged user namespaces: {}",
        match unprivileged {
            Some(true) => "available",
            Some(false) => "DISABLED",
            None => "unknown",
        }
    );

    match landlock::abi_version() {
        Ok(abi) => println!("  Landlock: available (ABI {abi})"),
        Err(_) => println!("  Landlock: NOT available"),
    }

    match seccomp::check_available() {
        Ok(()) => println!(
            "  seccomp: available (profiles: {}, {})",
            SeccompProfile::Default.as_str(),
            SeccompProfile::Strict.as_str()
        ),
        Err(_) => println!("  seccomp: NOT available"),
    }
    let actions = std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    println!("  seccomp actions: {actions}");
    println!();

    println!("Bubblewrap:");
    match bubblewrap::locate() {
        Ok(path) => {
            let version = bubblewrap::version(&path).unwrap_or_else(|| "unknown".into());
            println!("  {} ({version})", path.display());
        }
        Err(_) => println!("  NOT installed"),
    }
    println!();

    println!("Configuration:");
    println!(
        "  global: {}",
        configuration::global_config_path().display()
    );
    println!(
        "  trust store: {}",
        crate::configuration::trust::trust_store_path().display()
    );
    println!(
        "  home: {}",
        paths::pretty(&paths::home_dir().unwrap_or_default())
    );
    Ok(0)
}
