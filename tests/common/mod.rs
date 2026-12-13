//! Shared helpers for the integration tests.
//!
//! Every test runs the real binary against a throw-away home directory and
//! checks real filesystem behaviour inside the sandbox. Tests skip (with a
//! message) on kernels or hosts that cannot provide the required mechanisms,
//! rather than reporting a false pass.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub fn sandbox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sandbox")
}

/// True when Bubblewrap and Landlock both work on this host. The suite tests
/// the full two-layer configuration, so it needs both.
pub fn supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let output = Command::new(sandbox_bin()).arg("status").output();
        match output {
            Ok(output) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                stdout.contains("Landlock: available")
                    && !stdout.contains("Bubblewrap:\n  NOT installed")
            }
            _ => false,
        }
    })
}

/// Print a skip message and return true when the host cannot run the tests.
pub fn skip_if_unsupported(test: &str) -> bool {
    if supported() {
        return false;
    }
    eprintln!("SKIP {test}: Bubblewrap or Landlock is not available on this host");
    true
}

pub struct TestEnv {
    pub root: PathBuf,
    pub home: PathBuf,
    pub workspace: PathBuf,
    pub sibling: PathBuf,
    pub docs: PathBuf,
    pub ssh_key: PathBuf,
    pub ssh_dir: PathBuf,
    pub shared_read: PathBuf,
    pub shared_write: PathBuf,
    pub outside: PathBuf,
    pub outside_secret: PathBuf,
}

impl TestEnv {
    pub fn new(name: &str) -> Self {
        let unique = format!(
            "sandbox-test-{}-{}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            name
        );
        let root = std::env::temp_dir().join(unique);
        let home = root.join("home");
        let workspace = home.join("Projects").join("apps");
        let sibling = home.join("Projects").join("other-project");
        let docs = home.join("Documents");
        let ssh_dir = home.join(".ssh");
        let ssh_key = ssh_dir.join("id_ed25519");
        let shared_read = root.join("shared-docs");
        let shared_write = root.join("shared-work");
        let outside = root.join("outside");
        let outside_secret = outside.join("secret.txt");

        for dir in [
            &workspace,
            &sibling,
            &docs,
            &ssh_dir,
            &shared_read,
            &shared_write,
            &outside,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::create_dir_all(workspace.join("project-a")).unwrap();
        std::fs::write(
            workspace.join("project-a").join("file.txt"),
            "workspace-data",
        )
        .unwrap();
        std::fs::write(workspace.join("README.md"), "readme").unwrap();
        std::fs::write(&ssh_key, "SSH-PRIVATE-KEY").unwrap();
        std::fs::write(docs.join("private.txt"), "DOCUMENT-SECRET").unwrap();
        std::fs::write(sibling.join("other.txt"), "OTHER-PROJECT").unwrap();
        std::fs::write(&outside_secret, "OUTSIDE-SECRET").unwrap();
        std::fs::write(shared_read.join("doc.txt"), "SHARED-DOC").unwrap();
        std::fs::write(shared_write.join("work.txt"), "SHARED-WORK").unwrap();

        Self {
            root,
            home,
            workspace,
            sibling,
            docs,
            ssh_key,
            ssh_dir,
            shared_read,
            shared_write,
            outside,
            outside_secret,
        }
    }

    /// A configured command that runs the sandbox binary from the workspace.
    pub fn command(&self) -> Command {
        let mut command = Command::new(sandbox_bin());
        command
            .current_dir(&self.workspace)
            .env("HOME", &self.home)
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .env_remove("SANDBOX_LOG")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("SANDBOX_BWRAP");
        command
    }

    /// Run quietly (no banner) with extra arguments.
    pub fn run(&self, args: &[&str]) -> Output {
        self.command()
            .arg("--quiet")
            .args(args)
            .output()
            .expect("failed to run sandbox")
    }

    /// Run a shell script inside the sandbox.
    pub fn run_sh(&self, script: &str) -> Output {
        self.run(&["sh", "-c", script])
    }

    /// Run without the quiet flag.
    pub fn run_verbose(&self, args: &[&str]) -> Output {
        self.command()
            .args(args)
            .output()
            .expect("failed to run sandbox")
    }

    pub fn write_config(&self, contents: &str) {
        let dir = self.home.join(".config").join("sandbox");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), contents).unwrap();
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn combined(output: &Output) -> String {
    format!("{}{}", stdout(output), stderr(output))
}

pub fn assert_failed(output: &Output, what: &str) {
    assert!(
        !output.status.success(),
        "expected failure: {what}\nstdout:\n{}\nstderr:\n{}",
        stdout(output),
        stderr(output)
    );
}

pub fn assert_succeeded(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "expected success: {what}\nstdout:\n{}\nstderr:\n{}",
        stdout(output),
        stderr(output)
    );
}

pub fn assert_not_contains(output: &Output, needle: &str) {
    let all = combined(output);
    assert!(
        !all.contains(needle),
        "unexpected {needle:?} in output:\n{all}"
    );
}

pub fn assert_contains(output: &Output, needle: &str) {
    let all = combined(output);
    assert!(all.contains(needle), "missing {needle:?} in output:\n{all}");
}

pub fn path_str(path: &Path) -> String {
    path.display().to_string()
}
