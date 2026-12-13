//! Seccomp profile enforcement, checked by calling blocked syscalls from
//! inside the sandbox and by confirming that normal use still works.

mod common;

use common::*;

/// The syscalls are called through Python's `ctypes`, so the test needs an
/// interpreter in both the host and the sandbox runtime.
fn python3_available() -> bool {
    std::process::Command::new("python3")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn skip(test: &str) -> bool {
    if skip_if_unsupported(test) {
        return true;
    }
    if !python3_available() {
        eprintln!("SKIP {test}: python3 is not available on this host");
        return true;
    }
    false
}

const PTRACE_SCRIPT: &str = "import ctypes; l=ctypes.CDLL('libc.so.6', use_errno=True); \
     r=l.ptrace(0,0,0,0); print('ptrace', r, ctypes.get_errno())";

#[test]
fn default_profile_blocks_ptrace_in_children() {
    if skip("default_profile_blocks_ptrace_in_children") {
        return;
    }
    let env = TestEnv::new("seccomp-ptrace");
    // sh is filtered too, and the interpreter is a grandchild: the filter must
    // survive fork and exec.
    let output = env.run_sh(&format!("python3 -c \"{PTRACE_SCRIPT}\""));
    assert_succeeded(&output, "ptrace attempt under the default profile");
    assert_contains(&output, "ptrace -1 1");
}

#[test]
fn seccomp_can_be_disabled_explicitly() {
    if skip("seccomp_can_be_disabled_explicitly") {
        return;
    }
    let env = TestEnv::new("seccomp-off");
    env.write_config("[security]\nseccomp = false\n");
    let output = env.run_sh(&format!("python3 -c \"{PTRACE_SCRIPT}\""));
    assert_succeeded(&output, "ptrace attempt with seccomp disabled");
    assert_contains(&output, "ptrace 0 0");
}

#[test]
fn strict_profile_blocks_namespace_creation_but_keeps_processes_working() {
    if skip("strict_profile_blocks_namespace_creation_but_keeps_processes_working") {
        return;
    }
    let env = TestEnv::new("seccomp-strict");
    env.write_config("[security]\nseccomp = true\nseccomp_profile = \"strict\"\n");

    let script = "import ctypes, subprocess; \
                  l=ctypes.CDLL('libc.so.6', use_errno=True); \
                  print('unshare', l.unshare(0x10000000), ctypes.get_errno()); \
                  print(subprocess.run(['sh','-c','echo child-ok'], \
                        capture_output=True, text=True).stdout.strip())";
    let output = env.run_sh(&format!("python3 -c \"{script}\""));
    assert_succeeded(&output, "strict profile");
    assert_contains(&output, "unshare -1 1");
    assert_contains(&output, "child-ok");
}

#[test]
fn unknown_seccomp_profile_fails_closed() {
    if skip_if_unsupported("unknown_seccomp_profile_fails_closed") {
        return;
    }
    let env = TestEnv::new("seccomp-bad-profile");
    env.write_config("[security]\nseccomp = true\nseccomp_profile = \"paranoid\"\n");
    let output = env.run_sh("echo should-not-run");
    assert_failed(&output, "unknown seccomp profile");
    assert_contains(&output, "paranoid");
    assert_not_contains(&output, "should-not-run");
}

#[test]
fn inspect_reports_the_active_profile() {
    if skip_if_unsupported("inspect_reports_the_active_profile") {
        return;
    }
    let env = TestEnv::new("seccomp-inspect");
    let output = env.run(&["--inspect", "sh", "-c", "true"]);
    assert_succeeded(&output, "inspect with seccomp");
    assert_contains(&output, "seccomp");
    assert_contains(&output, "default syscall denylist");
    assert_contains(&output, "nothing is enforced yet");
}
